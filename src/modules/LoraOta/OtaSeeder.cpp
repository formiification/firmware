#include "OtaSeeder.h"

#if defined(LORA_OTA_NODE) || defined(LORA_OTA_HUB)

#include "MeshRadio.h"
#include "NodeDB.h"
#include "RadioLibInterface.h"
#include "Router.h"
#include "airtime.h"
#include "gps/RTC.h"
#include "mesh/Throttle.h"
#include <algorithm>
#include <cstring>

using ota_common::OtaFrameHeader;
using ota_common::OtaFrameType;

namespace lora_ota
{
namespace
{
constexpr size_t FRAGMENT = 200; // leaves room for PKI overhead under the 233-byte payload cap
constexpr uint32_t RELAY_START_RETRY_MS = 60 * 1000;
// At the slow pace the target rightly asks for a block only every 6-7 min: re-kick later than that, but before its
// 10 min idle limit closes the session.
constexpr uint32_t RELAY_REKICK_MS = 60 * 1000, RELAY_REKICK_SLOW_MS = 8 * 60 * 1000;
constexpr uint32_t RELAY_SILENCE_MS = 15 * 60 * 1000;
constexpr uint32_t RELAY_VERIFY_WAIT_MS = 5 * 60 * 1000;
constexpr uint32_t KEY_RESTORE_INTERVAL_MS = 10 * 1000; // at most one restore of a guarded key per 10 s
constexpr uint32_t PACKET_OVERHEAD = 16 + 12 + 6;       // header, PKI tag/nonce, Data protobuf around our payload

constexpr uint32_t FAST_START_RETRY_MS = 15 * 1000;
constexpr uint32_t FAST_NO_PROGRESS_MS = 15 * 60 * 1000;
constexpr uint32_t FAST_BUDGET_RECHECK_MS = 5 * 1000;
constexpr uint32_t FAST_MANIFEST_WAIT_MS = 5 * 1000; // the target checks the signature before it can answer
constexpr uint8_t FAST_QUERIES = 4;                  // unanswered Queries before a new Start
constexpr uint8_t FAST_MAX_REPEAT = 5;
constexpr uint8_t FAST_MIN_TRIES = 6, FAST_WINDOW = 12; // block attempts that decide about the repeat count
constexpr uint8_t FAST_QUEUE_MAX = 2;                   // frames waiting for the radio before we hold back
constexpr uint8_t PHASE_RECEIVING = 1, PHASE_VERIFYING = 2, PHASE_READY = 3, PHASE_FAILED = 4;
constexpr uint8_t STAGING_READY = 3, STAGING_INSTALLED = 5;

// The target's Status says it holds this very image, checked: ready to install, or already installed and running.
bool holdsVerified(const ota_common::Manifest &m, const uint8_t *p, size_t n)
{
    return n >= 32 && p[1] != PHASE_RECEIVING && p[1] != PHASE_VERIFYING && (p[2] == STAGING_READY || p[2] == STAGING_INSTALLED) &&
           memcmp(p + 24, m.output_sha256, 8) == 0;
}

uint16_t fragments(size_t len)
{
    return (len + FRAGMENT - 1) / FRAGMENT;
}
} // namespace

const char *relayStateName(RelayState s)
{
    static const char *const names[] = {"idle",    "starting", "sending", "sent",     "verified", "failed",
                                        "aborted", "timeout",  "refused", "no-image", "stopped",  "busy"};
    const auto i = static_cast<uint8_t>(s);
    return i < sizeof(names) / sizeof(names[0]) ? names[i] : "?";
}

uint32_t frameAirMs(size_t len)
{
    return RadioLibInterface::instance ? RadioLibInterface::instance->getPacketTime(len + PACKET_OVERHEAD) : 0;
}

float fastLimitPercent()
{
    const float limit = getEffectiveDutyCycle();
    if (config.lora.override_duty_cycle || limit >= 100)
        return FAST_MAX_PERCENT;
    return std::min(FAST_MAX_PERCENT, limit * FAST_DUTY_OF_LIMIT);
}

// ---------- KeyGuard

void KeyGuard::reset(NodeNum n)
{
    *this = KeyGuard{};
    node = n;
#if !MESHTASTIC_EXCLUDE_PKI
    meshtastic_NodeInfoLite_public_key_t k;
    if (n && nodeDB->copyPublicKey(n, k) && k.size == 32) {
        memcpy(key, k.bytes, 32);
        have = true;
    }
#endif
}

void KeyGuard::from(const meshtastic_MeshPacket &mp)
{
    if (node && mp.from == node && mp.pki_encrypted && mp.public_key.size == 32) {
        memcpy(key, mp.public_key.bytes, 32);
        have = true;
    }
}

bool KeyGuard::keep()
{
#if !MESHTASTIC_EXCLUDE_PKI
    if (!have || !node)
        return false;
    meshtastic_NodeInfoLite_public_key_t k;
    if (nodeDB->copyPublicKey(node, k))
        return false; // still known (a different key came from the peer's own NodeInfo: leave it alone)
    if (lastRestoreMs && Throttle::isWithinTimespanMs(lastRestoreMs, KEY_RESTORE_INTERVAL_MS))
        return false;
    lastRestoreMs = millis();
    // AdminChannelProven: the key decrypted this peer's PKI frames in this session (AEAD), so the peer holds it.
    nodeDB->commitRemoteKey(node, key, NodeDB::KeyCommitTrust::AdminChannelProven);
    meshtastic_NodeInfoLite *info = nodeDB->getMeshNode(node);
    uint32_t now = getValidTime(RTCQualityFromNet);
    if (info && now && info->last_heard < now)
        info->last_heard = now; // a re-created entry with last_heard 0 would be the next eviction victim
    LOG_WARN("LoRa OTA: node database lost the key of 0x%08x mid-transfer, restored it", node);
    return true;
#else
    return false;
#endif
}

// ---------- Seeder

bool Seeder::begin(NodeNum t, uint8_t ch, uint8_t duty, SeedSource *src, bool fastMode, bool hideFrames)
{
    const ota_common::Manifest &m = src->manifest();
    block_.assign(m.block_size, 0);
    leaves_.clear();
    leaves_.reserve(m.block_count);
    for (uint32_t off = 0; off < m.payload_length; off += m.block_size) {
        uint32_t blen = off + m.block_size <= m.payload_length ? m.block_size : m.payload_length - off;
        if (!src->read(off, block_.data(), blen)) {
            leaves_.clear();
            return false;
        }
        leaves_.push_back(ota_common::hash_leaf(block_.data(), blen));
    }
    src_ = src;
    target = t;
    channel = ch;
    dutyPermille = duty;
    unansweredStarts = 0;
    resumes = 0;
    nodeInfoPushes = 0;
    session = (uint8_t)random(1, 256);
    over_ = false;
    hide = hideFrames;
    hidden = false;
    ackedCount = 0;
    baseHave = 0;
    targetPhase = 0xFF;
    targetReject = 0;
    state = RelayState::Starting;
    startedMs = lastRxMs_ = millis();
    lastStartMs_ = 0;
    lastQueryMs_ = 0;
    doneMs_ = 0;
    fast = fastMode;
    repeat = 1;
    step_ = FastStep::Send;
    have_ = 0;
    blockFails_ = queries_ = tries_ = triesOk_ = 0;
    nextTxMs_ = progressMs_ = millis();
    host_.seedNeedKey(target, channel); // relay frames to the target are DMs too
    return true;
}

void Seeder::sendSimple(uint8_t type, uint16_t index)
{
    OtaFrameHeader h{static_cast<OtaFrameType>(type), session, index, 0, 0};
    uint8_t f[ota_common::kFrameHeaderLen];
    ota_common::frame_header_pack(h, f);
    host_.seedSend(target, channel, f, sizeof(f));
}

void Seeder::sendUnit(uint8_t type, uint16_t index, const uint8_t *data, size_t len)
{
    uint8_t f[ota_common::kFrameHeaderLen + FRAGMENT];
    if (len == 0) {
        sendSimple(type, index);
        return;
    }
    for (size_t off = 0; off < len; off += FRAGMENT) {
        size_t n = len - off < FRAGMENT ? len - off : FRAGMENT;
        OtaFrameHeader h{static_cast<OtaFrameType>(type), session, index, (uint16_t)off, (uint16_t)len};
        ota_common::frame_header_pack(h, f);
        memcpy(f + ota_common::kFrameHeaderLen, data + off, n);
        host_.seedSend(target, channel, f, ota_common::kFrameHeaderLen + n);
    }
}

void Seeder::frame(const OtaFrameHeader &h, const uint8_t *p, size_t n)
{
    uint8_t type = static_cast<uint8_t>(h.type);
    if (type == static_cast<uint8_t>(LoraOtaExtFrame::Status)) {
        if (n >= 4) {
            targetPhase = p[1];
            targetReject = p[3];
            if (active() && state == RelayState::Done && src_) {
                if (p[1] == PHASE_READY || holdsVerified(src_->manifest(), p, n))
                    finish(RelayState::Verified);
                else if (p[1] == PHASE_FAILED)
                    finish(RelayState::Failed);
            }
        }
        if (fast && active() && src_)
            fastStatus(h.session, p, n);
        return;
    }
    if (h.session != session || !src_)
        return;
    if (hide && (h.type == OtaFrameType::Request || h.type == OtaFrameType::Ack || h.type == OtaFrameType::Done) &&
        (h.total & FEATURE_HIDDEN))
        hidden = true;
    lastRxMs_ = millis();
    // One unanswered Start is routine: a target pacing itself at a low duty asks for the next block less often
    // than our 60 s re-kick. Two or more mean it really went silent mid-transfer and came back.
    if (unansweredStarts >= 2 && ackedCount > 0) {
        if (resumes < UINT16_MAX)
            resumes++;
        LOG_INFO("LoRa OTA: relay target 0x%08x answered again after %u Starts (resume %u)", target, unansweredStarts, resumes);
    }
    unansweredStarts = 0;
    if (fast && (h.type == OtaFrameType::Request || h.type == OtaFrameType::Ack)) {
        fastFrame(h, p, n);
        return;
    }
    const ota_common::Manifest &m = src_->manifest();
    switch (h.type) {
    case OtaFrameType::Request:
        if (state == RelayState::Starting)
            state = RelayState::Transferring;
        if (h.index < m.block_count)
            setHeld(h.index); // it asks for the lowest block it lacks
        if (!airTime->isTxAllowedAirUtil()) {
            LOG_DEBUG("LoRa OTA: relay paused, airtime budget used"); // the target re-requests after its poll
            return;
        }
        if (h.index == ota_common::kIndexManifest) {
            uint8_t unit[sizeof(ota_common::Manifest) + 64];
            memcpy(unit, &m, sizeof(m));
            memcpy(unit + sizeof(m), src_->signature(), 64);
            sendUnit(static_cast<uint8_t>(OtaFrameType::Manifest), h.index, unit, sizeof(unit));
        } else if (h.index < m.block_count) {
            uint32_t off = (uint32_t)h.index * m.block_size;
            uint32_t blen = off + m.block_size <= m.payload_length ? m.block_size : m.payload_length - off;
            if (!src_->read(off, block_.data(), blen)) {
                LOG_ERROR("LoRa OTA: cannot read block %u of the seeded image", h.index);
                return;
            }
            std::vector<ota_common::Hash256> proof = ota_common::merkle_proof(leaves_, h.index);
            sendUnit(static_cast<uint8_t>(OtaFrameType::Proof), h.index, reinterpret_cast<const uint8_t *>(proof.data()),
                     proof.size() * sizeof(ota_common::Hash256));
            sendUnit(static_cast<uint8_t>(OtaFrameType::Block), h.index, block_.data(), blen);
        }
        break;
    case OtaFrameType::Ack:
        if (h.index < m.block_count && h.index >= progress())
            setHeld(h.index + 1);
        break;
    case OtaFrameType::Done:
        ackedCount = m.block_count;
        state = RelayState::Done;
        doneMs_ = millis();
        host_.seedProgress(true);
        break;
    case OtaFrameType::Abort:
        finish(RelayState::Aborted);
        break;
    default:
        break;
    }
}

void Seeder::setHeld(uint16_t have)
{
    if (have < baseHave)
        baseHave = have; // it lost its staged copy and starts lower than it was at the beginning
    ackedCount = have - baseHave;
    host_.seedProgress(false);
}

void Seeder::sendStart()
{
    const ota_common::Manifest &m = src_->manifest();
    host_.seedNeedKey(target, channel); // the first request (at SeedTo) or its answer may be lost
    if (unansweredStarts < 255)
        unansweredStarts++;
    // A target that lost OUR key drops our PKI frames silently and cannot ask for the key itself: after the
    // second unanswered Start (then every fourth) send it our NodeInfo, even though we know its key.
    if (unansweredStarts >= 2 && (unansweredStarts - 2) % 4 == 0 && host_.seedPushNodeInfo(target, channel)) {
        if (nodeInfoPushes < UINT16_MAX)
            nodeInfoPushes++;
        LOG_INFO("LoRa OTA: relay target 0x%08x silent, sent it our NodeInfo (%u)", target, nodeInfoPushes);
    }
    uint8_t f[ota_common::kFrameHeaderLen + START_FEATURES + 1];
    OtaFrameHeader h{OtaFrameType::Start, session, 0, 0, 0};
    ota_common::frame_header_pack(h, f);
    uint8_t *b = f + ota_common::kFrameHeaderLen;
    putLe16(b, m.block_size);
    putLe16(b + 2, m.block_count);
    putLe32(b + 4, m.payload_length);
    putLe16(b + 8, sizeof(ota_common::Manifest));
    putLe16(b + 10, 64);
    b[12] = dutyPermille; // the target paces its requests to this
    b[START_FEATURES] = hide ? FEATURE_HIDDEN : 0;
    host_.seedSend(target, channel, f, sizeof(f));
    lastStartMs_ = millis();
}

void Seeder::tick()
{
    if (!active() || !src_)
        return;
    if (fast) {
        fastTick();
        return;
    }
    if (!airTime->isTxAllowedAirUtil()) {
        lastRxMs_ = millis(); // our own pause: do not count it as target silence
        return;
    }
    const uint32_t rekickMs = dutyPermille <= SLOW_SEED_DUTY_PERMILLE ? RELAY_REKICK_SLOW_MS : RELAY_REKICK_MS;
    if (state == RelayState::Transferring && Throttle::hasElapsed(lastRxMs_, rekickMs) &&
        Throttle::hasElapsed(lastStartMs_, rekickMs)) {
        state = RelayState::Starting; // target may have closed its idle session: re-kick, it resumes from flash
    }
    if (state == RelayState::Starting && (lastStartMs_ == 0 || Throttle::hasElapsed(lastStartMs_, RELAY_START_RETRY_MS))) {
        sendStart();
    }
    if (state == RelayState::Done) {
        if (Throttle::hasElapsed(doneMs_, RELAY_VERIFY_WAIT_MS))
            return finish(RelayState::Done); // verified state unknown; the panel can query the target
        if (Throttle::hasElapsed(doneMs_, 30 * 1000) && (lastQueryMs_ == 0 || Throttle::hasElapsed(lastQueryMs_, 60 * 1000))) {
            sendSimple(static_cast<uint8_t>(LoraOtaExtFrame::Query), 0);
            lastQueryMs_ = millis();
        }
        return;
    }
    if (Throttle::hasElapsed(lastRxMs_, RELAY_SILENCE_MS))
        finish(RelayState::Timeout);
}

void Seeder::finish(RelayState s)
{
    if (s == RelayState::Cancelled || s == RelayState::Timeout)
        sendSimple(static_cast<uint8_t>(OtaFrameType::Abort), 0);
    state = s;
    over_ = true;
    leaves_.clear();
    leaves_.shrink_to_fit();
    block_.clear();
    block_.shrink_to_fit();
    first_.clear();
    first_.shrink_to_fit();
    LOG_INFO("LoRa OTA: relay to 0x%08x finished (%u)", target, (unsigned)s);
    host_.seedFinished(s);
}

// ---------- fast mode

uint32_t Seeder::nextTickMs() const
{
    if (!fast || !active())
        return 1000;
    const int32_t left = (int32_t)(nextTxMs_ - millis());
    return left <= 20 ? 20 : std::min<int32_t>(left, 200);
}

void Seeder::fastLoad(uint16_t index)
{
    const ota_common::Manifest &m = src_->manifest();
    unit_ = index;
    cursor_ = 0;
    step_ = FastStep::Send;
    if (index == ota_common::kIndexManifest) {
        first_.resize(sizeof(m) + 64);
        memcpy(first_.data(), &m, sizeof(m));
        memcpy(first_.data() + sizeof(m), src_->signature(), 64);
        blockLen_ = 0;
        return;
    }
    const uint32_t off = (uint32_t)index * m.block_size;
    blockLen_ = std::min<uint32_t>(m.block_size, m.payload_length - off);
    if (!src_->read(off, block_.data(), blockLen_)) {
        LOG_ERROR("LoRa OTA: cannot read block %u of the seeded image", index);
        finish(RelayState::NoImage);
        return;
    }
    const std::vector<ota_common::Hash256> proof = ota_common::merkle_proof(leaves_, index);
    first_.resize(proof.size() * sizeof(ota_common::Hash256));
    if (!first_.empty())
        memcpy(first_.data(), proof.data(), first_.size());
}

void Seeder::fastSent(size_t len)
{
    const float share = fastLimitPercent();
    nextTxMs_ = millis() + (uint32_t)(frameAirMs(len) * 100 / std::max(share, 0.1f));
}

void Seeder::fastSendFragment()
{
    // Copies of a fragment go out back to back: the target ignores a fragment it already has, but starts the unit
    // over when it sees offset 0 again, so the unit as a whole must not be cycled.
    const uint16_t firstCount = std::max<uint16_t>(fragments(first_.size()), 1); // an empty proof is one empty frame
    const uint16_t frag = cursor_ / repeat;
    const bool isFirst = frag < firstCount;
    const uint8_t *data = isFirst ? first_.data() : block_.data();
    const size_t total = isFirst ? first_.size() : blockLen_;
    const size_t off = (isFirst ? frag : frag - firstCount) * FRAGMENT;
    const size_t n = std::min(total - off, FRAGMENT);
    const OtaFrameType type = !isFirst                               ? OtaFrameType::Block
                              : unit_ == ota_common::kIndexManifest ? OtaFrameType::Manifest
                                                                     : OtaFrameType::Proof;
    uint8_t f[ota_common::kFrameHeaderLen + FRAGMENT];
    OtaFrameHeader h{type, session, unit_, (uint16_t)off, (uint16_t)total};
    ota_common::frame_header_pack(h, f);
    if (n)
        memcpy(f + ota_common::kFrameHeaderLen, data + off, n);
    host_.seedSend(target, channel, f, ota_common::kFrameHeaderLen + n);
    fastSent(ota_common::kFrameHeaderLen + n);
    if (++cursor_ >= (firstCount + fragments(blockLen_)) * repeat) {
        step_ = FastStep::WaitAck;
        waitFromMs_ = millis();
        waitMs_ = unit_ == ota_common::kIndexManifest ? FAST_MANIFEST_WAIT_MS : 2000 + 4 * frameAirMs(FRAGMENT);
    }
}

void Seeder::fastQuery()
{
    sendSimple(static_cast<uint8_t>(LoraOtaExtFrame::Query), 0);
    fastSent(ota_common::kFrameHeaderLen);
    queries_++;
    step_ = FastStep::WaitStatus;
    waitFromMs_ = millis();
    waitMs_ = 2000 + 6 * frameAirMs(FRAGMENT);
}

void Seeder::fastBlockResult(bool ok)
{
    // One lost fragment loses the block, so on a weak link sending each fragment more than once costs less airtime
    // than repeating blocks. Step up when under half of the attempts get through, down when all of a window do.
    tries_++;
    if (ok)
        triesOk_++;
    if (tries_ >= FAST_MIN_TRIES && triesOk_ * 2 < tries_ && repeat < FAST_MAX_REPEAT) {
        repeat++;
    } else if (tries_ < FAST_WINDOW) {
        return;
    } else if (triesOk_ == tries_ && repeat > 1) {
        repeat--;
    }
    tries_ = triesOk_ = 0;
}

void Seeder::fastAdvance(uint16_t have)
{
    if (have > have_)
        progressMs_ = millis();
    have_ = have;
    blockFails_ = 0;
    setHeld(have);
    if (have_ < src_->manifest().block_count)
        fastLoad(have_);
    else
        fastQuery(); // all delivered: its Done may be lost, the Status tells
}

void Seeder::fastFrame(const OtaFrameHeader &h, const uint8_t *, size_t)
{
    queries_ = 0;
    if (state == RelayState::Done)
        return;
    if (h.type == OtaFrameType::Ack) {
        // The target acks any valid block but stores only the next one in order: trust just the one we are sending.
        if (state == RelayState::Transferring && h.index == have_ && unit_ == h.index) {
            fastBlockResult(true);
            fastAdvance(have_ + 1);
        }
        return;
    }
    if (h.index == ota_common::kIndexManifest) {
        if (unit_ != h.index || step_ != FastStep::Send || cursor_ == 0)
            fastLoad(h.index);
        state = RelayState::Transferring;
    } else if (h.index < src_->manifest().block_count) { // the lowest block it lacks
        const bool started = state == RelayState::Transferring && unit_ == h.index && h.index == have_;
        state = RelayState::Transferring;
        if (!started)
            fastAdvance(h.index);
    }
}

void Seeder::fastStatus(uint8_t statusSession, const uint8_t *p, size_t n)
{
    if (n < 32)
        return;
    lastRxMs_ = millis();
    unansweredStarts = 0;
    queries_ = 0;
    if (state == RelayState::Done)
        return;
    const ota_common::Manifest &m = src_->manifest();
    const uint8_t phase = p[1];
    const uint16_t have = std::min<uint16_t>((uint16_t)(p[4] | p[5] << 8), m.block_count);
    const bool ours = memcmp(p + 24, m.output_sha256, 8) == 0;
    if (holdsVerified(m, p, n)) { // whatever its session: it may have installed the image and rebooted
        ackedCount = m.block_count;
        finish(RelayState::Verified);
        return;
    }
    if (ours && phase == PHASE_VERIFYING && statusSession == session) {
        ackedCount = m.block_count;
        state = RelayState::Done;
        doneMs_ = millis();
        host_.seedProgress(true);
        return;
    }
    if (phase != PHASE_RECEIVING || statusSession != session) { // no session with us: (re)start it
        state = RelayState::Starting;
        return;
    }
    const bool waiting = state == RelayState::Starting || step_ != FastStep::Send;
    state = RelayState::Transferring;
    if (!waiting)
        return; // a late answer: the unit on air is newer
    if (!ours) {
        fastLoad(ota_common::kIndexManifest);
    } else if (have != have_ || unit_ == ota_common::kIndexManifest) {
        if (unit_ == have_ && have > have_)
            fastBlockResult(true); // only its Ack was lost
        fastAdvance(have);
    } else if (have >= m.block_count) {
        waitFromMs_ = millis(); // it holds everything and is about to verify: ask again after the wait
    } else {
        fastBlockResult(false);
        // A restarted session needs the manifest again before it takes blocks, and nothing says it is missing.
        fastLoad(++blockFails_ % 3 == 0 ? ota_common::kIndexManifest : have_);
    }
}

void Seeder::fastTick()
{
    if ((int32_t)(millis() - nextTxMs_) < 0)
        return;
    const bool unlimited = config.lora.override_duty_cycle || getEffectiveDutyCycle() >= 100;
    if (!unlimited && airTime->utilizationTXPercent() >= fastLimitPercent()) {
        nextTxMs_ = millis() + FAST_BUDGET_RECHECK_MS;
        lastRxMs_ = progressMs_ = millis(); // our own pause: do not count it as target silence
        return;
    }
    const meshtastic_QueueStatus q = router->getQueueStatus();
    if (q.maxlen - q.free >= FAST_QUEUE_MAX)
        return; // busy channel: frames piling up in the radio queue would delay our replies
    if (state == RelayState::Done) {
        if (Throttle::hasElapsed(doneMs_, RELAY_VERIFY_WAIT_MS))
            return finish(RelayState::Done);
        if (Throttle::hasElapsed(doneMs_, 10 * 1000) && (lastQueryMs_ == 0 || Throttle::hasElapsed(lastQueryMs_, 15 * 1000))) {
            fastQuery();
            lastQueryMs_ = millis();
        }
        return;
    }
    if (Throttle::hasElapsed(progressMs_, FAST_NO_PROGRESS_MS))
        return finish(RelayState::Timeout);
    if (state == RelayState::Starting) {
        if (lastStartMs_ && !Throttle::hasElapsed(lastStartMs_, FAST_START_RETRY_MS))
            return;
        sendStart();
        fastLoad(ota_common::kIndexManifest);
        state = RelayState::Transferring;
        fastSent(ota_common::kFrameHeaderLen + START_FEATURES + 1);
        return;
    }
    switch (step_) {
    case FastStep::Send:
        fastSendFragment();
        break;
    case FastStep::WaitAck:
    case FastStep::WaitStatus:
        if (!Throttle::hasElapsed(waitFromMs_, waitMs_))
            break;
        if (queries_ >= FAST_QUERIES) {
            queries_ = 0;
            state = RelayState::Starting;
        } else {
            fastQuery();
        }
        break;
    }
}

} // namespace lora_ota

#endif

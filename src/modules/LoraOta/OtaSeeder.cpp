#include "OtaSeeder.h"

#if defined(LORA_OTA_NODE) || defined(LORA_OTA_HUB)

#include "NodeDB.h"
#include "airtime.h"
#include "gps/RTC.h"
#include "mesh/Throttle.h"
#include <cstring>

using ota_common::OtaFrameHeader;
using ota_common::OtaFrameType;

namespace lora_ota
{
namespace
{
constexpr size_t FRAGMENT = 200; // leaves room for PKI overhead under the 233-byte payload cap
constexpr uint32_t RELAY_START_RETRY_MS = 60 * 1000;
constexpr uint32_t RELAY_SILENCE_MS = 15 * 60 * 1000;
constexpr uint32_t RELAY_VERIFY_WAIT_MS = 5 * 60 * 1000;
constexpr uint32_t KEY_RESTORE_INTERVAL_MS = 10 * 1000; // at most one restore of a guarded key per 10 s
} // namespace

const char *relayStateName(RelayState s)
{
    static const char *const names[] = {"idle",    "starting", "sending", "sent",     "verified", "failed",
                                        "aborted", "timeout",  "refused", "no-image", "stopped",  "busy"};
    const auto i = static_cast<uint8_t>(s);
    return i < sizeof(names) / sizeof(names[0]) ? names[i] : "?";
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

bool Seeder::begin(NodeNum t, uint8_t ch, uint8_t duty, SeedSource *src)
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
    acked_.assign(m.block_count, false);
    ackedCount = 0;
    baseHave = 0;
    targetPhase = 0xFF;
    targetReject = 0;
    state = RelayState::Starting;
    startedMs = lastRxMs_ = millis();
    lastStartMs_ = 0;
    lastQueryMs_ = 0;
    doneMs_ = 0;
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
            if (state == RelayState::Done && (p[1] == 3 || p[1] == 4))
                finish(p[1] == 3 ? RelayState::Verified : RelayState::Failed);
        }
        return;
    }
    if (h.session != session || !src_)
        return;
    lastRxMs_ = millis();
    // One unanswered Start is routine: a target pacing itself at a low duty asks for the next block less often
    // than our 60 s re-kick. Two or more mean it really went silent mid-transfer and came back.
    if (unansweredStarts >= 2 && ackedCount > 0) {
        if (resumes < UINT16_MAX)
            resumes++;
        LOG_INFO("LoRa OTA: relay target 0x%08x answered again after %u Starts (resume %u)", target, unansweredStarts, resumes);
    }
    unansweredStarts = 0;
    const ota_common::Manifest &m = src_->manifest();
    switch (h.type) {
    case OtaFrameType::Request:
        if (state == RelayState::Starting)
            state = RelayState::Transferring;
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
        if (h.index < acked_.size() && !acked_[h.index]) {
            acked_[h.index] = true;
            ackedCount++;
            host_.seedProgress(false);
        }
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

void Seeder::tick()
{
    if (!active() || !src_)
        return;
    if (!airTime->isTxAllowedAirUtil()) {
        lastRxMs_ = millis(); // our own pause: do not count it as target silence
        return;
    }
    if (state == RelayState::Transferring && Throttle::hasElapsed(lastRxMs_, 60 * 1000) &&
        Throttle::hasElapsed(lastStartMs_, 60 * 1000)) {
        state = RelayState::Starting; // target may have closed its idle session: re-kick, it resumes from flash
    }
    if (state == RelayState::Starting && (lastStartMs_ == 0 || Throttle::hasElapsed(lastStartMs_, RELAY_START_RETRY_MS))) {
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
        uint8_t f[ota_common::kFrameHeaderLen + 13];
        OtaFrameHeader h{OtaFrameType::Start, session, 0, 0, 0};
        ota_common::frame_header_pack(h, f);
        uint8_t *b = f + ota_common::kFrameHeaderLen;
        putLe16(b, m.block_size);
        putLe16(b + 2, m.block_count);
        putLe32(b + 4, m.payload_length);
        putLe16(b + 8, sizeof(ota_common::Manifest));
        putLe16(b + 10, 64);
        b[12] = dutyPermille; // the target paces its requests to this
        host_.seedSend(target, channel, f, sizeof(f));
        lastStartMs_ = millis();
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
    leaves_.clear();
    leaves_.shrink_to_fit();
    acked_.clear();
    acked_.shrink_to_fit();
    block_.clear();
    block_.shrink_to_fit();
    LOG_INFO("LoRa OTA: relay to 0x%08x finished (%u)", target, (unsigned)s);
    host_.seedFinished(s);
}

} // namespace lora_ota

#endif

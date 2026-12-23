#include "LoraOtaModule.h"

#if defined(LORA_OTA_NODE)

#include "MeshService.h"
#include "NodeDB.h"
#include "OtaInstall.h"
#include "OtaUnxz.h"
#include "RadioLibInterface.h"
#include "UptimeClock.h"
#include "airtime.h"
#include "gps/RTC.h"
#include "main.h"
#include "mesh/Throttle.h"
#include "modules/NodeInfoModule.h"
#include "ota_common/sha256.h"
#include <algorithm>
#include <cstring>

LoraOtaModule *loraOtaModule;

using namespace lora_ota;
using ota_common::OtaFrameHeader;
using ota_common::OtaFrameType;

namespace
{
constexpr uint32_t POLL_MIN_MS = 3 * 1000;
constexpr uint32_t POLL_MAX_MS = 30 * 1000;
constexpr uint32_t GAP_INITIAL_MS = 2000;
constexpr uint32_t SESSION_IDLE_MS = 10 * 60 * 1000;
constexpr size_t VERIFY_IN_STEP = 8 * 1024;
constexpr uint32_t NEIGHBOR_QUERY_INTERVAL_MS = 30 * 1000;
constexpr uint32_t STATUS_JITTER_MIN_MS = 300;
constexpr uint32_t STATUS_JITTER_MAX_MS = 4000;
constexpr uint32_t KEY_REQUEST_INTERVAL_MS = 60 * 1000;
// Receiver side of the airtime share the seeder asks for in Start (OtaProtocol.h): default and clamp.
constexpr uint16_t RX_DUTY_DEFAULT_PERMILLE = 35, RX_DUTY_MIN_PERMILLE = 5, RX_DUTY_MAX_PERMILLE = 45;
constexpr int REPLY_EXTRA_HOPS = 2;
constexpr uint32_t POLL_BACKOFF_MAX_MS = 60 * 1000;
constexpr uint32_t INSTALL_REBOOT_DELAY_MS = 3000;      // lets the Installing status leave the radio
constexpr uint32_t TEXT_INSTALL_REBOOT_DELAY_MS = 8000; // the !install reply is a queued PKI text: give it time
const char ACTIVATE_TAG[] = "LOTA-ACTIVATE";
} // namespace

struct LoraOtaModule::Verify {
    ota_unxz *dec = nullptr;
    ota_common::Sha256 sha;
    size_t inPos = 0;
    uint32_t outLen = 0;
    bool vectorsChecked = false;
    uint8_t out[1024];
    ~Verify() { ota_unxz_destroy(dec); }
};

LoraOtaModule::~LoraOtaModule() = default;

LoraOtaModule::LoraOtaModule() : SinglePortModule("loraota", meshtastic_PortNum_LORA_OTA_APP), concurrency::OSThread("LoraOta")
{
    staging.load();
    switch (staging.state()) {
    case StagingState::Ready:
        phase = Phase::Ready;
        break;
    case StagingState::Received:
        phase = Phase::Verifying; // rebooted mid-verify
        break;
    default:
        break;
    }
    loadAdminKeys();
    LOG_INFO("LoRa OTA: app 0x%x-0x%x, staging state %u", appStart(), imageEnd(), (unsigned)staging.state());
}

void LoraOtaModule::loadAdminKeys()
{
    verifier = ota_common::AdminKeyVerifier();
    for (pb_size_t i = 0; i < config.security.admin_key_count; i++) {
        if (config.security.admin_key[i].size == 32)
            verifier.add_key(config.security.admin_key[i].bytes);
    }
}

void LoraOtaModule::sendTo(NodeNum to, uint8_t channel, const uint8_t *data, size_t len, bool zeroHop)
{
    meshtastic_MeshPacket *p = allocDataPacket();
    if (!p)
        return;
    if (len > sizeof(p->decoded.payload.bytes)) {
        packetPool.release(p);
        return;
    }
    p->to = to;
    p->channel = channel;
    int hops = zeroHop ? 0 : hopsTo(to);
    if (hops > 0) // the way back is often longer than the way here: leave replies some room
        hops = std::min(hops + REPLY_EXTRA_HOPS, HOP_MAX);
    if (hops >= 0)
        p->hop_limit = hops; // bulk frames never flood; a direct neighbour is answered at 0 hops
    p->want_ack = false;
    if (p->hop_limit == 0 && ((relay.active() && relay.hidden && to == relay.target) || (seederHidden && to == seeder)))
        p->via_mqtt = true; // "do not publish", see FEATURE_HIDDEN
    if (len && !loraOtaBulkFrame(data[0]))
        p->priority = meshtastic_MeshPacket_Priority_RESPONSE;
    p->decoded.payload.size = len;
    memcpy(p->decoded.payload.bytes, data, len);
    service->sendToMesh(p);
}

void LoraOtaModule::sendSimple(NodeNum to, uint8_t channel, uint8_t type, uint8_t session, uint16_t index, bool zeroHop)
{
    OtaFrameHeader h{static_cast<OtaFrameType>(type), session, index, 0, 0};
    uint8_t f[ota_common::kFrameHeaderLen];
    ota_common::frame_header_pack(h, f);
    sendTo(to, channel, f, sizeof(f), zeroHop);
}

uint32_t LoraOtaModule::requestWaitMs() const
{
    uint32_t need = reqAirMs * 1000 / rxDutyPermille, since = millis() - reqFromMs;
    return reqFromMs && since < need ? need - since : 0;
}

void LoraOtaModule::sendRequestNow(const uint8_t *data, size_t len)
{
    sendTo(seeder, seederChannel, data, len, true);
    reqFromMs = lastPollMs = millis();
    reqAirMs = frameAirMs(len);
    pendingReqLen = 0;
}

void LoraOtaModule::send_frame(const uint8_t *data, size_t len)
{
    uint8_t own[ota_common::kFrameHeaderLen]; // the receiver's frames are bare headers: Request, Ack, Done
    if (len == sizeof(own)) {
        memcpy(own, data, len);
        own[6] |= FEATURE_HIDDEN; // low byte of `total`
        data = own;
    }
    if (len && data[0] == static_cast<uint8_t>(OtaFrameType::Request) && len <= sizeof(pendingReq)) {
        uint32_t wait = requestWaitMs();
        if (!wait) {
            sendRequestNow(data, len);
        } else { // the latest request wins; it goes out when the airtime share allows
            memcpy(pendingReq, data, len);
            pendingReqLen = len;
            setIntervalFromNow(wait);
        }
        return;
    }
    sendTo(seeder, seederChannel, data, len, true);
    reqAirMs += frameAirMs(len);
}

// Our replies are DMs, and the router refuses a DM to a node whose public key it lacks (only traceroute,
// NodeInfo, position and routing are exempt). Swap NodeInfo so the peer's next retry gets an answer.
void LoraOtaModule::requestKey(NodeNum peer, uint8_t channel)
{
#if !MESHTASTIC_EXCLUDE_PKI
    meshtastic_NodeInfoLite_public_key_t key;
    if (!nodeInfoModule || isBroadcast(peer) || nodeDB->copyPublicKey(peer, key))
        return;
    if (peer == keyAsked && Throttle::isWithinTimespanMs(keyAskedMs, KEY_REQUEST_INTERVAL_MS))
        return;
    LOG_INFO("LoRa OTA: no public key for 0x%08x, requesting its NodeInfo", peer);
    // Short timeout: the routine path skips a NodeInfo sent in the last ~30 min, e.g. the one sent at boot.
    // Only a NodeInfo that went out starts the hold-off; a skipped one is retried on the peer's next frame.
    if (nodeInfoModule->sendOurNodeInfo(peer, true, channel, true)) {
        keyAsked = peer;
        keyAskedMs = millis();
    }
#else
    (void)peer;
    (void)channel;
#endif
}

void LoraOtaModule::noteHops(const meshtastic_MeshPacket &mp)
{
    if (mp.hop_start < mp.hop_limit)
        return;
    uint8_t hops = mp.hop_start - mp.hop_limit;
    for (auto &e : peerHops)
        if (e.node == mp.from) {
            e.hops = hops;
            return;
        }
    peerHops[peerHopsNext] = {mp.from, hops};
    peerHopsNext = (peerHopsNext + 1) % (sizeof(peerHops) / sizeof(peerHops[0]));
}

int LoraOtaModule::hopsTo(NodeNum peer) const
{
    for (const auto &e : peerHops)
        if (e.node == peer && peer)
            return e.hops;
    return -1; // unknown: the node's default hop limit
}

bool LoraOtaModule::isAdminCommand(const meshtastic_MeshPacket &mp) const
{
    if (!mp.pki_encrypted || mp.public_key.size != 32)
        return false;
    for (pb_size_t i = 0; i < config.security.admin_key_count; i++) {
        const auto &k = config.security.admin_key[i];
        if (k.size == 32 && memcmp(k.bytes, mp.public_key.bytes, 32) == 0)
            return true;
    }
    return false;
}

void LoraOtaModule::sendStatus(NodeNum to, uint8_t channel, NodeNum via, int8_t viaSnrQ)
{
    uint8_t b[ota_common::kFrameHeaderLen + STATUS_LEN] = {0};
    OtaFrameHeader h{static_cast<OtaFrameType>(LoraOtaExtFrame::Status), sessionId, 0, 0, 0};
    ota_common::frame_header_pack(h, b);
    uint8_t *p = b + ota_common::kFrameHeaderLen;
    const ota_common::Manifest &m = staging.manifest();
    p[0] = STATUS_VERSION;
    p[1] = static_cast<uint8_t>(phase);
    p[2] = static_cast<uint8_t>(staging.state());
    p[3] = lastReject;
    putLe16(p + 4, staging.persistedCount());
    putLe16(p + 6, staging.hasManifest() ? m.block_count : 0);
    putLe32(p + 8, imageEnd());
    putLe32(p + 12, OTA_META_ADDR);
    loadAdminKeys(); // keys may have changed via admin since boot
    p[16] = verifier.key_count();
    p[17] = config.security.admin_key_count;
    p[18] = static_cast<uint8_t>(relay.state);
    p[19] = relay.targetPhase;
    putLe32(p + 20, relay.target);
    if (staging.hasManifest())
        memcpy(p + 24, m.output_sha256, 8);
    strncpy(reinterpret_cast<char *>(p + 32), optstr(APP_ENV), 32);
    strncpy(reinterpret_cast<char *>(p + 64), optstr(APP_VERSION), 48);
    putLe32(p + 112, appStart());           // lets the panel check that a package fits before sending it
    putLe32(p + 116, via);                  // node whose 0-hop Query we answer (a remote neighbour query), else 0
    p[120] = static_cast<uint8_t>(viaSnrQ); // SNR of that Query here, dB * 4
    auto sat8 = [](uint16_t v) { return static_cast<uint8_t>(v > 255 ? 255 : v); };
    p[121] = sat8(keyRestores);          // peer keys put back into the node database (since boot)
    p[122] = sat8(relay.nodeInfoPushes); // our NodeInfo sent to a silent relay target
    p[123] = sat8(relay.resumes);        // relay target answered again after going silent
    p[124] = sat8(rxResumes);            // receive sessions resumed from flash (since boot)
    p[STATUS_FEATURES] = FEATURE_SEED_SPEED | FEATURE_HIDDEN;
    sendTo(to, channel, b, sizeof(b), false);
}

void LoraOtaModule::handleQuery(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n)
{
    NodeNum to = mp.from, via = 0;
    int8_t snrQ = 0;
    if (n >= 4) { // relayed neighbour query: answer the node that asked for it, say whose broadcast we heard
        NodeNum replyTo = (NodeNum)p[0] | (NodeNum)p[1] << 8 | (NodeNum)p[2] << 16 | (NodeNum)p[3] << 24;
        if (replyTo && replyTo != nodeDB->getNodeNum()) {
            to = replyTo;
            via = mp.from;
            float q = mp.rx_snr * 4;
            snrQ = static_cast<int8_t>(q > 127 ? 127 : q < -128 ? -128 : q);
            requestKey(to, mp.channel);
        }
    }
    if (!isBroadcast(mp.to)) {
        sendStatus(to, mp.channel, via, snrQ);
        return;
    }
    pendingStatus = {to, mp.channel, via, snrQ, millis(), (uint32_t)random(STATUS_JITTER_MIN_MS, STATUS_JITTER_MAX_MS)};
    setIntervalFromNow(pendingStatus.delayMs);
}

void LoraOtaModule::handleQueryNeighbors(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n)
{
    if (!isAdminCommand(mp)) {
        LOG_WARN("LoRa OTA: QueryNeighbors from 0x%08x refused (not an admin key over PKI)", mp.from);
        return;
    }
    if (lastNeighborQueryMs && Throttle::isWithinTimespanMs(lastNeighborQueryMs, NEIGHBOR_QUERY_INTERVAL_MS))
        return;
    lastNeighborQueryMs = millis();
    NodeNum replyTo = n >= 4 ? (NodeNum)p[0] | (NodeNum)p[1] << 8 | (NodeNum)p[2] << 16 | (NodeNum)p[3] << 24 : mp.from;
    uint8_t f[ota_common::kFrameHeaderLen + 4];
    OtaFrameHeader h{static_cast<OtaFrameType>(LoraOtaExtFrame::Query), 0, 0, 0, 0};
    ota_common::frame_header_pack(h, f);
    putLe32(f + ota_common::kFrameHeaderLen, replyTo);
    LOG_INFO("LoRa OTA: neighbour query for 0x%08x", replyTo);
    sendTo(NODENUM_BROADCAST, mp.channel, f, sizeof(f), true);
}

void LoraOtaModule::startSession(const meshtastic_MeshPacket &mp, uint8_t session)
{
    loadAdminKeys();
    rx.reset();
    verify.reset();
    seeder = mp.from;
    seederChannel = mp.channel;
    seederHidden = false; // the Start being handled may set it
    sessionId = session;
    lastReject = 0;
    frameGapMs = GAP_INITIAL_MS;
    rxDutyPermille = RX_DUTY_DEFAULT_PERMILLE; // the Start being handled may set it
    reqFromMs = reqAirMs = 0;
    pendingReqLen = 0;
    unansweredPolls = 0;
    rx.reset(new ota_common::OtaReceiver(staging, *this, session, &verifier));
    staging.attach(rx.get());
    phase = Phase::Receiving;
    if (staging.state() == StagingState::Receiving && staging.persistedCount() > 0 && rxResumes < UINT16_MAX)
        rxResumes++;
    rxKey.reset(mp.from);
    rxKey.from(mp);
    LOG_INFO("LoRa OTA: session 0x%x from 0x%08x (%u admin keys)", session, seeder, (unsigned)verifier.key_count());
}

void LoraOtaModule::endSession()
{
    staging.detach();
    rx.reset();
    rxKey = lora_ota::KeyGuard{};
    if (phase == Phase::Receiving)
        phase = Phase::Idle;
}

void LoraOtaModule::captureManifest(const OtaFrameHeader &h, const uint8_t *p, size_t n)
{
    // OtaReceiver keeps only the manifest; the signature is needed to re-seed this image later.
    if (h.total != sizeof(manifestBuf) || h.off != manifestFill || h.off + n > sizeof(manifestBuf)) {
        if (h.off == 0 && h.total == sizeof(manifestBuf) && n <= sizeof(manifestBuf)) {
            manifestFill = 0;
        } else {
            return;
        }
    }
    memcpy(manifestBuf + manifestFill, p, n);
    manifestFill += n;
}

void LoraOtaModule::afterFrame()
{
    if (rx->manifest_ready() && manifestFill == sizeof(manifestBuf) &&
        memcmp(manifestBuf, &rx->manifest(), sizeof(ota_common::Manifest)) == 0)
        staging.setSignature(manifestBuf + sizeof(ota_common::Manifest));
    if (staging.rejected() != Reject::None) {
        lastReject = static_cast<uint8_t>(staging.rejected());
        LOG_WARN("LoRa OTA: manifest rejected (%u)", lastReject);
        sendSimple(seeder, seederChannel, static_cast<uint8_t>(OtaFrameType::Abort), sessionId, 0, true);
        endSession();
        return;
    }
    if (rx->aborted()) {
        LOG_WARN("LoRa OTA: session aborted (bad signature or geometry)");
        lastReject = static_cast<uint8_t>(Reject::BadSignature);
        sendSimple(seeder, seederChannel, static_cast<uint8_t>(OtaFrameType::Abort), sessionId, 0, true);
        endSession();
        return;
    }
    if (rx->complete()) {
        LOG_INFO("LoRa OTA: all %u blocks received", (unsigned)rx->blocks_total());
        staging.flush();
        endSession();
        phase = Phase::Verifying;
        setIntervalFromNow(0);
    }
}

ProcessMessage LoraOtaModule::handleReceived(const meshtastic_MeshPacket &mp)
{
    if (isFromUs(&mp))
        return ProcessMessage::STOP;
    OtaFrameHeader h;
    const uint8_t *data = mp.decoded.payload.bytes;
    size_t len = mp.decoded.payload.size;
    if (!ota_common::frame_header_unpack(data, len, h))
        return ProcessMessage::STOP;
    const uint8_t *body = data + ota_common::kFrameHeaderLen;
    size_t bodyLen = len - ota_common::kFrameHeaderLen;
    uint8_t type = static_cast<uint8_t>(h.type);
    noteHops(mp);
    requestKey(mp.from, mp.channel);

    if (type == static_cast<uint8_t>(LoraOtaExtFrame::Query)) {
        handleQuery(mp, body, bodyLen);
        return ProcessMessage::STOP;
    }
    if (type == static_cast<uint8_t>(LoraOtaExtFrame::QueryNeighbors)) {
        handleQueryNeighbors(mp, body, bodyLen);
        return ProcessMessage::STOP;
    }
    if (type == static_cast<uint8_t>(LoraOtaExtFrame::SeedTo)) {
        handleSeedTo(mp, body, bodyLen);
        return ProcessMessage::STOP;
    }
    if (type == static_cast<uint8_t>(LoraOtaExtFrame::Activate)) {
        handleActivate(mp, body, bodyLen);
        return ProcessMessage::STOP;
    }
    if (relayActive() && mp.from == relay.target) {
        relayKey.from(mp);
        relay.frame(h, body, bodyLen);
        return ProcessMessage::STOP;
    }

    bool sessionLive = rx && Throttle::isWithinTimespanMs(lastFrameMs, SESSION_IDLE_MS);
    if (h.type == OtaFrameType::Start) {
        if (phase == Phase::Verifying || relayActive())
            return ProcessMessage::STOP; // the staged image is in use
        if (sessionLive && mp.from != seeder)
            return ProcessMessage::STOP; // busy with another seeder
        if (!rx || mp.from != seeder || h.session != sessionId) {
            startSession(mp, h.session);
            manifestFill = 0;
        }
    }
    if (!rx || mp.from != seeder)
        return ProcessMessage::STOP;
    rxKey.from(mp);

    uint32_t now = millis();
    uint32_t gap = now - lastFrameMs;
    if (gap < POLL_MAX_MS) // learn the seeder's frame pacing; a lost fragment is re-requested after a few gaps
        frameGapMs = (frameGapMs * 4 + gap) / 5;
    lastFrameMs = lastPollMs = now;
    if (h.type == OtaFrameType::Manifest)
        captureManifest(h, body, bodyLen);
    if (h.type == OtaFrameType::Start) {
        uint16_t d = bodyLen >= 13 ? body[12] : RX_DUTY_DEFAULT_PERMILLE;
        seederHidden = bodyLen > START_FEATURES && (body[START_FEATURES] & FEATURE_HIDDEN);
        rxDutyPermille = d < RX_DUTY_MIN_PERMILLE ? RX_DUTY_MIN_PERMILLE : d > RX_DUTY_MAX_PERMILLE ? RX_DUTY_MAX_PERMILLE : d;
    }
    reqAirMs += frameAirMs(len); // the seeder's airtime counts against our share
    unansweredPolls = 0;
    rx->on_frame(data, len);
    afterFrame();
    return ProcessMessage::STOP;
}

void LoraOtaModule::handleActivate(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n)
{
    const ota_common::Manifest &m = staging.manifest();
    bool ready = phase != Phase::Installing && !rx && !relayActive() && staging.state() == StagingState::Ready;
    bool imageMatches = n >= 32 && staging.hasManifest() && memcmp(p, m.output_sha256, 32) == 0;
    bool authorized = isAdminCommand(mp);
    if (!authorized && n >= 32 + 64) {
        uint8_t msg[sizeof(ACTIVATE_TAG) - 1 + 32];
        memcpy(msg, ACTIVATE_TAG, sizeof(ACTIVATE_TAG) - 1);
        memcpy(msg + sizeof(ACTIVATE_TAG) - 1, p, 32);
        loadAdminKeys();
        authorized = verifier.verify(msg, sizeof(msg), p + 32, 64);
    }
    if (!ready || !imageMatches || !authorized) {
        LOG_WARN("LoRa OTA: Activate from 0x%08x refused (ready=%d image=%d auth=%d)", mp.from, ready, imageMatches, authorized);
        sendStatus(mp.from, mp.channel);
        return;
    }
    LOG_INFO("LoRa OTA: installing staged image on reboot (requested by 0x%08x)", mp.from);
    phase = Phase::Installing;
    sendStatus(mp.from, mp.channel);
    installNow(INSTALL_REBOOT_DELAY_MS);
}

void LoraOtaModule::installNow(uint32_t rebootDelayMs)
{
    staging.flush();
    phase = Phase::Installing;
    requestInstall();
    rebootAtMsec = Time::timerEndsAtMillis(rebootDelayMs);
}

bool LoraOtaModule::relayActive() const
{
    return relay.active();
}

void LoraOtaModule::handleSeedTo(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n)
{
    NodeNum target = n >= 4 ? (NodeNum)p[0] | (NodeNum)p[1] << 8 | (NodeNum)p[2] << 16 | (NodeNum)p[3] << 24 : 0;
    uint8_t channel = n >= 5 ? p[4] : 0;
    const SeedSpeed speed = n >= 6 ? seedSpeedFrom(p[5]) : SeedSpeed::Normal;
    RelayState refusal = RelayState::Idle;
    if (!isAdminCommand(mp))
        refusal = RelayState::Denied;
    else if (target == 0) {
        if (relayActive())
            relay.finish(RelayState::Cancelled);
        return;
    } else if (relayActive() && target == relay.target) {
        relayCtl.commander = mp.from;
        relayCtl.commanderChannel = mp.channel;
        relayReport(true);
        return;
    }
    if (refusal == RelayState::Idle)
        refusal = beginRelay(target, channel, relayDutyPermille(speed), speed == SeedSpeed::Fast, n >= 6 && (p[5] & SEED_HIDDEN));
    if (refusal != RelayState::Starting) {
        LOG_WARN("LoRa OTA: SeedTo 0x%08x from 0x%08x refused (%u)", target, mp.from, (unsigned)refusal);
        sendSeedReport(mp.from, mp.channel, target, refusal, 0xFF, 0, 0, 0, 0);
        return;
    }
    relayCtl.commander = mp.from;
    relayCtl.commanderChannel = mp.channel;
    LOG_INFO("LoRa OTA: seeding staged image to 0x%08x for 0x%08x", target, mp.from);
    relayReport(true);
}

RelayState LoraOtaModule::beginRelay(NodeNum target, uint8_t channel, uint8_t dutyPermille, bool fast, bool hide)
{
    if (relayActive() || rx || phase == Phase::Verifying || phase == Phase::Installing)
        return RelayState::Busy;
    if (!staging.seedable() || target == 0 || target == nodeDB->getNodeNum())
        return RelayState::NoImage;
    relayCtl = RelayCtl{};
    if (!relay.begin(target, channel, dutyPermille, &stagingSource, fast, hide))
        return RelayState::NoImage;
    relayKey.reset(target);
    setIntervalFromNow(0);
    return RelayState::Starting;
}

bool LoraOtaModule::StagingSource::read(uint32_t off, uint8_t *buf, size_t len)
{
    const ota_common::Manifest &m = st_.manifest();
    if (off + len > m.payload_length)
        return false;
    memcpy(buf, reinterpret_cast<const uint8_t *>(st_.stagingStart()) + off, len);
    return true;
}

void LoraOtaModule::seedSend(NodeNum to, uint8_t channel, const uint8_t *data, size_t len)
{
    sendTo(to, channel, data, len, true);
}

bool LoraOtaModule::seedPushNodeInfo(NodeNum to, uint8_t channel)
{
#if !MESHTASTIC_EXCLUDE_PKI
    // No reply wanted: the target needs OUR key; we keep its key (KeyGuard), and its reply would mostly be held back
    // by its NodeInfo windows anyway, so asking only costs airtime.
    return nodeInfoModule && nodeInfoModule->sendOurNodeInfo(to, false, channel, true);
#else
    (void)to;
    (void)channel;
    return false;
#endif
}

void LoraOtaModule::seedFinished(RelayState s)
{
    relayReport(true);
    if (relayCtl.textTo && textNotify) {
        char msg[96];
        snprintf(msg, sizeof(msg), "OTA seed !%08x %s %u/%u", relay.target, relayStateName(s), relay.ackedCount, relay.total());
        textNotify(relayCtl.textTo, relayCtl.textKey, msg);
        relayCtl.textTo = 0;
    }
}

void LoraOtaModule::sendSeedReport(NodeNum to, uint8_t channel, NodeNum target, RelayState state, uint8_t targetPhase,
                                   uint16_t acked, uint16_t total, uint8_t reject, uint8_t session)
{
    uint8_t f[ota_common::kFrameHeaderLen + 12];
    OtaFrameHeader h{static_cast<OtaFrameType>(LoraOtaExtFrame::SeedReport), session, 0, 0, 0};
    ota_common::frame_header_pack(h, f);
    uint8_t *b = f + ota_common::kFrameHeaderLen;
    putLe32(b, target);
    b[4] = static_cast<uint8_t>(state);
    b[5] = targetPhase;
    putLe16(b + 6, acked);
    putLe16(b + 8, total);
    b[10] = reject;
    b[11] = 0;
    sendTo(to, channel, f, sizeof(f), false);
}

void LoraOtaModule::relayReport(bool force)
{
    if (!relayCtl.commander)
        return;
    const uint16_t total = relay.total();
    uint8_t decile = total ? (uint8_t)(relay.ackedCount * 10 / total) : 0;
    if (!force && decile == relayCtl.lastReportDecile)
        return; // at most ~10 progress reports per session over the multi-hop path
    relayCtl.lastReportDecile = decile;
    sendSeedReport(relayCtl.commander, relayCtl.commanderChannel, relay.target, relay.state, relay.targetPhase, relay.ackedCount,
                   total, relay.targetReject, relay.session);
}

bool LoraOtaModule::consumeOutput(Verify &v, const ota_common::Manifest &m, size_t n)
{
    if (!v.vectorsChecked) {
        uint32_t sp, reset;
        memcpy(&sp, v.out, 4);
        memcpy(&reset, v.out + 4, 4);
        if ((sp & 0xFFF00000) != 0x20000000 || reset < appStart() || reset >= appStart() + m.output_length) {
            LOG_ERROR("LoRa OTA: image vector table is not an app at 0x%x", appStart());
            return false;
        }
        v.vectorsChecked = true;
    }
    v.outLen += n;
    if (v.outLen > m.output_length)
        return false;
    v.sha.update(v.out, n);
    return true;
}

bool LoraOtaModule::verifyStep()
{
    const ota_common::Manifest &m = staging.manifest();
    if (!verify) {
        verify.reset(new Verify());
        verify->dec = ota_unxz_create(m.reserved0 & 0xFF, (m.flags & FLAG_ARMTHUMB) != 0);
        if (!verify->dec) {
            LOG_ERROR("LoRa OTA: no RAM for the LZMA decoder");
            return false;
        }
    }
    Verify &v = *verify;
    const uint8_t *in = reinterpret_cast<const uint8_t *>(staging.stagingStart());
    size_t inEnd = v.inPos + VERIFY_IN_STEP;
    if (inEnd > m.payload_length)
        inEnd = m.payload_length;

    ota_unxz_ret r;
    for (;;) {
        size_t outPos = 0;
        r = ota_unxz_run(v.dec, in, &v.inPos, inEnd, v.out, &outPos, sizeof(v.out));
        if (outPos && !consumeOutput(v, m, outPos))
            return false;
        if (r != OTA_UNXZ_OK || (outPos < sizeof(v.out) && v.inPos >= inEnd))
            break;
    }
    if (r == OTA_UNXZ_OK)
        return v.inPos < m.payload_length; // more input next round, or truncated stream
    if (r != OTA_UNXZ_END)
        return false;

    uint8_t digest[ota_common::kSha256Len];
    v.sha.finish(digest);
    bool ok = v.outLen == m.output_length && memcmp(digest, m.output_sha256, sizeof(digest)) == 0;
    verify.reset();
    staging.setState(ok ? StagingState::Ready : StagingState::Failed);
    phase = ok ? Phase::Ready : Phase::Failed;
    LOG_INFO("LoRa OTA: verification %s", ok ? "passed, image ready" : "FAILED");
    if (seeder)
        sendStatus(seeder, seederChannel);
    return true;
}

int32_t LoraOtaModule::runOnce()
{
    if (pendingStatus.to && !Throttle::isWithinTimespanMs(pendingStatus.setMs, pendingStatus.delayMs)) {
        PendingStatus s = pendingStatus;
        pendingStatus.to = 0;
        sendStatus(s.to, s.channel, s.via, s.viaSnrQ);
    }
    if (phase == Phase::Verifying) {
        if (!verifyStep()) {
            verify.reset();
            staging.setState(StagingState::Failed);
            phase = Phase::Failed;
            LOG_WARN("LoRa OTA: verification FAILED");
            if (seeder)
                sendStatus(seeder, seederChannel);
            return 1000;
        }
        return phase == Phase::Verifying ? 0 : 1000;
    }
    if (rx && rxKey.keep() && keyRestores < UINT16_MAX)
        keyRestores++;
    if (relayActive() && relayKey.keep() && keyRestores < UINT16_MAX)
        keyRestores++;
    relay.tick();
    if (rx) {
        if (Throttle::hasElapsed(lastFrameMs, SESSION_IDLE_MS)) {
            LOG_INFO("LoRa OTA: session idle, progress kept (%u/%u)", (unsigned)rx->blocks_have(), (unsigned)rx->blocks_total());
            endSession();
        } else if (pendingReqLen && !requestWaitMs()) {
            sendRequestNow(pendingReq, pendingReqLen);
        } else {
            // A poll left unanswered (seeder silent or out of airtime) doubles the interval, up to a minute.
            uint32_t interval = std::min(POLL_MAX_MS, std::max(POLL_MIN_MS, 4 * frameGapMs))
                                << std::min<uint8_t>(unansweredPolls, 5);
            if (!pendingReqLen && Throttle::hasElapsed(lastPollMs, std::min(interval, POLL_BACKOFF_MAX_MS))) {
                lastPollMs = millis();
                if (unansweredPolls < 255)
                    unansweredPolls++;
                rx->poll();
            }
        }
    }
    return relay.nextTickMs();
}

// ---------- text commands (NodeListCmd)

LoraOtaModule::TextResult LoraOtaModule::textSeed(NodeNum target, NodeNum requester, const uint8_t *key, SeedSpeed speed,
                                                  bool hide)
{
    if (relayActive())
        return relay.target == target ? TextResult::SameTarget : TextResult::Busy;
    switch (beginRelay(target, 0, seedDutyPermille(speed), speed == SeedSpeed::Fast, hide)) {
    case RelayState::Starting:
        relayCtl.textTo = requester;
        memcpy(relayCtl.textKey, key, sizeof(relayCtl.textKey));
        LOG_INFO("LoRa OTA: seeding staged image to 0x%08x for 0x%08x (text command)", target, requester);
        return TextResult::Ok;
    case RelayState::NoImage:
        return TextResult::NoImage;
    default:
        return TextResult::Busy;
    }
}

LoraOtaModule::TextResult LoraOtaModule::textSeedStop()
{
    if (!relayActive())
        return TextResult::Idle;
    relayCtl.textTo = 0; // the !seed stop reply already tells the admin
    relay.finish(RelayState::Cancelled);
    return TextResult::Ok;
}

LoraOtaModule::TextResult LoraOtaModule::textInstall()
{
    if (staging.state() == StagingState::Installed && staging.hasManifest())
        return TextResult::Installed;
    if (phase == Phase::Installing || rx || relayActive())
        return TextResult::Busy;
    if (staging.state() != StagingState::Ready)
        return TextResult::NotReady;
    LOG_INFO("LoRa OTA: installing staged image on reboot (text command)");
    installNow(TEXT_INSTALL_REBOOT_DELAY_MS);
    return TextResult::Ok;
}

const char *LoraOtaModule::helpText()
{
    return "!ota: image, seed and duty status\n!seed ID: send our image to a direct neighbour (2% airtime)\n"
           "!seed stop\n!install: install a ready image and reboot";
}

void LoraOtaModule::verLine(char *out, size_t len) const
{
    // The image this node holds for LoRaOTA: state, version, blocks stored, and whether it can seed it onward.
    if (!staging.hasManifest()) {
        snprintf(out, len, "\nOTA none");
        return;
    }
    static const char *const names[] = {"none", "rx", "verify", "ready", "failed", "installed"};
    const auto s = static_cast<uint32_t>(staging.state());
    const ota_common::Manifest &m = staging.manifest();
    snprintf(out, len, "\nOTA %s %.*s %lu/%lu%s", s < 6 ? names[s] : "?", (int)strnlen(m.base_version, sizeof(m.base_version)),
             m.base_version, (unsigned long)staging.persistedCount(), (unsigned long)m.block_count,
             staging.seedable() ? " seed" : "");
}

void LoraOtaModule::textStatus(char *out, size_t len) const
{
    static const char *const stateNames[] = {"none", "rx", "verify", "ready", "failed", "installed"};
    static const char *const phaseNames[] = {"idle", "receiving", "verifying", "ready", "failed", "installing"};
    size_t n = 0;
    if (!staging.hasManifest()) {
        n = snprintf(out, len, "OTA none");
    } else {
        const ota_common::Manifest &m = staging.manifest();
        const auto s = static_cast<uint32_t>(staging.state());
        n = snprintf(out, len, "OTA %s %.*s %lu/%lu%s", s < 6 ? stateNames[s] : "?",
                     (int)strnlen(m.base_version, sizeof(m.base_version)), m.base_version,
                     (unsigned long)staging.persistedCount(), (unsigned long)m.block_count, staging.seedable() ? " seed" : "");
    }
    const auto ph = static_cast<uint8_t>(phase);
    if (n < len && phase != Phase::Idle)
        n += snprintf(out + n, len - n, "\nnode %s", ph < 6 ? phaseNames[ph] : "?");
    if (n < len && relay.state != RelayState::Idle)
        n += snprintf(out + n, len - n, "\nseed !%08x %s %u/%u", relay.target, relayStateName(relay.state), relay.ackedCount,
                      (unsigned)relay.total());
    if (n < len && relay.fast && relayActive())
        n += snprintf(out + n, len - n, " fast %u%% x%u", (unsigned)fastLimitPercent(), relay.repeat);
    else if (n < len && relayActive() && relay.dutyPermille == SLOW_SEED_DUTY_PERMILLE)
        n += snprintf(out + n, len - n, " slow 0.5%%");
    if (n < len && relayActive() && relay.hide)
        n += snprintf(out + n, len - n, relay.hidden ? " hidden" : " not hidden yet");
    if (n < len && (relay.resumes || relay.nodeInfoPushes || keyRestores || rxResumes))
        n += snprintf(out + n, len - n, "\nresumes: seed %u (nodeinfo %u), rx %u; keys restored %u", relay.resumes,
                      relay.nodeInfoPushes, rxResumes, keyRestores);
    if (n < len)
        snprintf(out + n, len - n, "\n!seed duty %u.%u%%", TEXT_SEED_DUTY_PERMILLE / 10, TEXT_SEED_DUTY_PERMILLE % 10);
}

#endif

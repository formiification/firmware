#include "LoraOtaModule.h"

#if defined(MESHTASTIC_LORA_OTA) && MESHTASTIC_LORA_OTA && defined(NRF52840_XXAA)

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
// 2: via + via SNR at 116. Key restores / NodeInfo pushes / resumes appended at 121 without a version bump:
// readers check the length, and panels that only accept versions 1-2 keep working.
constexpr uint8_t STATUS_VERSION = 2;
constexpr size_t STATUS_LEN = 125;
constexpr uint32_t NEIGHBOR_QUERY_INTERVAL_MS = 30 * 1000;
constexpr uint32_t STATUS_JITTER_MIN_MS = 300;
constexpr uint32_t STATUS_JITTER_MAX_MS = 4000;
constexpr size_t FRAGMENT = 200; // leaves room for PKI overhead under the 233-byte payload cap
constexpr uint32_t RELAY_START_RETRY_MS = 60 * 1000;
constexpr uint32_t RELAY_SILENCE_MS = 15 * 60 * 1000;
constexpr uint32_t RELAY_VERIFY_WAIT_MS = 5 * 60 * 1000;
constexpr uint32_t KEY_REQUEST_INTERVAL_MS = 60 * 1000;
constexpr uint32_t KEY_RESTORE_INTERVAL_MS = 10 * 1000; // at most one restore of a guarded key per 10 s
constexpr uint32_t PACKET_OVERHEAD = 16 + 12 + 6;       // header, PKI tag/nonce, Data protobuf around our payload
// Share of airtime a transfer may take, set by the seeder in Start (byte 12, permille) and enforced by the
// receiver; capped under the firmware's polite limit (half the EU868 duty cycle) so a relay never stalls on it.
constexpr uint16_t RX_DUTY_DEFAULT_PERMILLE = 35, RX_DUTY_MIN_PERMILLE = 5, RX_DUTY_MAX_PERMILLE = 45;
constexpr uint8_t RELAY_DUTY_PERMILLE = 35;     // node-to-node seed ordered by the panel (SeedTo)
constexpr uint8_t TEXT_SEED_DUTY_PERMILLE = 20; // node-to-node seed started by the !seed text command: always 2 %
constexpr uint32_t POLL_BACKOFF_MAX_MS = 60 * 1000;
constexpr uint32_t INSTALL_REBOOT_DELAY_MS = 3000;      // lets the Installing status leave the radio
constexpr uint32_t TEXT_INSTALL_REBOOT_DELAY_MS = 8000; // the !install reply is a queued PKI text: give it time
const char ACTIVATE_TAG[] = "LOTA-ACTIVATE";

void putLe16(uint8_t *p, uint16_t v)
{
    p[0] = v;
    p[1] = v >> 8;
}
void putLe32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = v >> (8 * i);
}
} // namespace

static const char *relayStateName(RelayState s)
{
    static const char *const names[] = {"idle",    "starting", "sending", "sent",     "verified", "failed",
                                        "aborted", "timeout",  "refused", "no-image", "stopped",  "busy"};
    const auto i = static_cast<uint8_t>(s);
    return i < sizeof(names) / sizeof(names[0]) ? names[i] : "?";
}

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
    if (hops >= 0)
        p->hop_limit = hops; // bulk frames never flood; replies go no further than the asker is
    p->want_ack = false;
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

uint32_t LoraOtaModule::frameAirMs(size_t len)
{
    return RadioLibInterface::instance ? RadioLibInterface::instance->getPacketTime(len + PACKET_OVERHEAD) : 0;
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

void LoraOtaModule::guardKey(KeyGuard &g, NodeNum node)
{
    g = KeyGuard{};
    g.node = node;
#if !MESHTASTIC_EXCLUDE_PKI
    meshtastic_NodeInfoLite_public_key_t k;
    if (node && nodeDB->copyPublicKey(node, k) && k.size == 32) {
        memcpy(g.key, k.bytes, 32);
        g.have = true;
    }
#endif
}

void LoraOtaModule::guardKeyFrom(KeyGuard &g, const meshtastic_MeshPacket &mp)
{
    // A PKI frame that decrypted proves the peer holds this key: the freshest copy there is.
    if (g.node && mp.from == g.node && mp.pki_encrypted && mp.public_key.size == 32) {
        memcpy(g.key, mp.public_key.bytes, 32);
        g.have = true;
    }
}

void LoraOtaModule::keepKey(KeyGuard &g)
{
#if !MESHTASTIC_EXCLUDE_PKI
    if (!g.have || !g.node)
        return;
    meshtastic_NodeInfoLite_public_key_t k;
    if (nodeDB->copyPublicKey(g.node, k))
        return; // still known (a different key came from the peer's own NodeInfo: leave it alone)
    if (g.lastRestoreMs && Throttle::isWithinTimespanMs(g.lastRestoreMs, KEY_RESTORE_INTERVAL_MS))
        return;
    g.lastRestoreMs = millis();
    // AdminChannelProven: the key decrypted this peer's PKI frames in this session (AEAD), so the peer holds it.
    nodeDB->commitRemoteKey(g.node, g.key, NodeDB::KeyCommitTrust::AdminChannelProven);
    meshtastic_NodeInfoLite *info = nodeDB->getMeshNode(g.node);
    uint32_t now = getValidTime(RTCQualityFromNet);
    if (info && now && info->last_heard < now)
        info->last_heard = now; // a re-created entry with last_heard 0 would be the next eviction victim
    if (keyRestores < UINT16_MAX)
        keyRestores++;
    LOG_WARN("LoRa OTA: node database lost the key of 0x%08x mid-transfer, restored it (%u)", g.node, keyRestores);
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
    guardKey(rxKey, mp.from);
    guardKeyFrom(rxKey, mp);
    LOG_INFO("LoRa OTA: session 0x%x from 0x%08x (%u admin keys)", session, seeder, (unsigned)verifier.key_count());
}

void LoraOtaModule::endSession()
{
    staging.detach();
    rx.reset();
    rxKey = KeyGuard{};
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
        guardKeyFrom(relayKey, mp);
        relayFrame(h, body, bodyLen);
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
    guardKeyFrom(rxKey, mp);

    uint32_t now = millis();
    uint32_t gap = now - lastFrameMs;
    if (gap < POLL_MAX_MS) // learn the seeder's frame pacing; a lost fragment is re-requested after a few gaps
        frameGapMs = (frameGapMs * 4 + gap) / 5;
    lastFrameMs = lastPollMs = now;
    if (h.type == OtaFrameType::Manifest)
        captureManifest(h, body, bodyLen);
    if (h.type == OtaFrameType::Start) {
        uint16_t d = bodyLen >= 13 ? body[12] : RX_DUTY_DEFAULT_PERMILLE;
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
    return relay.state == RelayState::Starting || relay.state == RelayState::Transferring || relay.state == RelayState::Done;
}

void LoraOtaModule::handleSeedTo(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n)
{
    NodeNum target = n >= 4 ? (NodeNum)p[0] | (NodeNum)p[1] << 8 | (NodeNum)p[2] << 16 | (NodeNum)p[3] << 24 : 0;
    uint8_t channel = n >= 5 ? p[4] : 0;
    RelayState refusal = RelayState::Idle;
    if (!isAdminCommand(mp))
        refusal = RelayState::Denied;
    else if (target == 0) {
        if (relayActive())
            relayFinish(RelayState::Cancelled);
        return;
    } else if (relayActive() && target == relay.target) {
        relay.commander = mp.from;
        relay.commanderChannel = mp.channel;
        relayReport(true);
        return;
    }
    if (refusal == RelayState::Idle)
        refusal = beginRelay(target, channel, RELAY_DUTY_PERMILLE);
    if (refusal != RelayState::Starting) {
        LOG_WARN("LoRa OTA: SeedTo 0x%08x from 0x%08x refused (%u)", target, mp.from, (unsigned)refusal);
        sendSeedReport(mp.from, mp.channel, target, refusal, 0xFF, 0, 0, 0, 0);
        return;
    }
    relay.commander = mp.from;
    relay.commanderChannel = mp.channel;
    LOG_INFO("LoRa OTA: seeding staged image to 0x%08x for 0x%08x", target, mp.from);
    relayReport(true);
}

RelayState LoraOtaModule::beginRelay(NodeNum target, uint8_t channel, uint8_t dutyPermille)
{
    if (relayActive() || rx || phase == Phase::Verifying || phase == Phase::Installing)
        return RelayState::Busy;
    if (!staging.seedable() || target == 0 || target == nodeDB->getNodeNum())
        return RelayState::NoImage;
    relay.commander = 0;
    relay.textTo = 0;
    const ota_common::Manifest &m = staging.manifest();
    relay.target = target;
    relay.channel = channel;
    relay.dutyPermille = dutyPermille;
    relay.unansweredStarts = 0;
    relay.resumes = 0;
    relay.nodeInfoPushes = 0;
    guardKey(relayKey, target);
    relay.session = (uint8_t)random(1, 256);
    relay.leaves.clear();
    relay.leaves.reserve(m.block_count);
    const uint8_t *payload = reinterpret_cast<const uint8_t *>(staging.stagingStart());
    for (uint32_t off = 0; off < m.payload_length; off += m.block_size) {
        uint32_t blen = off + m.block_size <= m.payload_length ? m.block_size : m.payload_length - off;
        relay.leaves.push_back(ota_common::hash_leaf(payload + off, blen));
    }
    relay.acked.assign(m.block_count, false);
    relay.ackedCount = 0;
    relay.targetPhase = 0xFF;
    relay.targetReject = 0;
    relay.lastReportDecile = 0;
    relay.state = RelayState::Starting;
    relay.startedMs = relay.lastRxMs = millis();
    relay.lastStartMs = 0;
    relay.doneMs = 0;
    requestKey(target, channel); // relay frames to the target are DMs too
    setIntervalFromNow(0);
    return RelayState::Starting;
}

void LoraOtaModule::relaySendUnit(uint8_t type, uint16_t index, const uint8_t *data, size_t len)
{
    uint8_t f[ota_common::kFrameHeaderLen + FRAGMENT];
    if (len == 0) {
        sendSimple(relay.target, relay.channel, type, relay.session, index, true);
        return;
    }
    for (size_t off = 0; off < len; off += FRAGMENT) {
        size_t n = len - off < FRAGMENT ? len - off : FRAGMENT;
        OtaFrameHeader h{static_cast<OtaFrameType>(type), relay.session, index, (uint16_t)off, (uint16_t)len};
        ota_common::frame_header_pack(h, f);
        memcpy(f + ota_common::kFrameHeaderLen, data + off, n);
        sendTo(relay.target, relay.channel, f, ota_common::kFrameHeaderLen + n, true);
    }
}

void LoraOtaModule::relayFrame(const OtaFrameHeader &h, const uint8_t *p, size_t n)
{
    uint8_t type = static_cast<uint8_t>(h.type);
    if (type == static_cast<uint8_t>(LoraOtaExtFrame::Status)) {
        if (n >= 4) {
            relay.targetPhase = p[1];
            relay.targetReject = p[3];
            if (relay.state == RelayState::Done && (p[1] == 3 || p[1] == 4))
                relayFinish(p[1] == 3 ? RelayState::Verified : RelayState::Failed);
        }
        return;
    }
    if (h.session != relay.session)
        return;
    relay.lastRxMs = millis();
    // One unanswered Start is routine: a target pacing itself at a low duty asks for the next block less often
    // than our 60 s re-kick. Two or more mean it really went silent mid-transfer and came back.
    if (relay.unansweredStarts >= 2 && relay.ackedCount > 0) {
        if (relay.resumes < UINT16_MAX)
            relay.resumes++;
        LOG_INFO("LoRa OTA: relay target 0x%08x answered again after %u Starts (resume %u)", relay.target, relay.unansweredStarts,
                 relay.resumes);
    }
    relay.unansweredStarts = 0;
    const ota_common::Manifest &m = staging.manifest();
    switch (h.type) {
    case OtaFrameType::Request:
        if (relay.state == RelayState::Starting)
            relay.state = RelayState::Transferring;
        if (!airTime->isTxAllowedAirUtil()) {
            LOG_DEBUG("LoRa OTA: relay paused, airtime budget used"); // the target re-requests after its poll
            return;
        }
        if (h.index == ota_common::kIndexManifest) {
            uint8_t unit[sizeof(ota_common::Manifest) + 64];
            memcpy(unit, &m, sizeof(m));
            memcpy(unit + sizeof(m), staging.signature(), 64);
            relaySendUnit(static_cast<uint8_t>(OtaFrameType::Manifest), h.index, unit, sizeof(unit));
        } else if (h.index < m.block_count) {
            std::vector<ota_common::Hash256> proof = ota_common::merkle_proof(relay.leaves, h.index);
            relaySendUnit(static_cast<uint8_t>(OtaFrameType::Proof), h.index, reinterpret_cast<const uint8_t *>(proof.data()),
                          proof.size() * sizeof(ota_common::Hash256));
            uint32_t off = (uint32_t)h.index * m.block_size;
            uint32_t blen = off + m.block_size <= m.payload_length ? m.block_size : m.payload_length - off;
            relaySendUnit(static_cast<uint8_t>(OtaFrameType::Block), h.index,
                          reinterpret_cast<const uint8_t *>(staging.stagingStart()) + off, blen);
        }
        break;
    case OtaFrameType::Ack:
        if (h.index < relay.acked.size() && !relay.acked[h.index]) {
            relay.acked[h.index] = true;
            relay.ackedCount++;
            relayReport(false);
        }
        break;
    case OtaFrameType::Done:
        relay.ackedCount = m.block_count;
        relay.state = RelayState::Done;
        relay.doneMs = millis();
        relayReport(true);
        break;
    case OtaFrameType::Abort:
        relayFinish(RelayState::Aborted);
        break;
    default:
        break;
    }
}

void LoraOtaModule::relayTick()
{
    if (!relayActive())
        return;
    if (!airTime->isTxAllowedAirUtil()) {
        relay.lastRxMs = millis(); // our own pause: do not count it as target silence
        return;
    }
    if (relay.state == RelayState::Transferring && Throttle::hasElapsed(relay.lastRxMs, 60 * 1000) &&
        Throttle::hasElapsed(relay.lastStartMs, 60 * 1000)) {
        relay.state = RelayState::Starting; // target may have closed its idle session: re-kick, it resumes from flash
    }
    if (relay.state == RelayState::Starting &&
        (relay.lastStartMs == 0 || Throttle::hasElapsed(relay.lastStartMs, RELAY_START_RETRY_MS))) {
        const ota_common::Manifest &m = staging.manifest();
        requestKey(relay.target, relay.channel); // the first request (at SeedTo) or its answer may be lost
        if (relay.unansweredStarts < 255)
            relay.unansweredStarts++;
#if !MESHTASTIC_EXCLUDE_PKI
        // A target that lost OUR key drops our PKI frames silently and cannot ask for the key itself: after the
        // second unanswered Start (then every fourth) send it our NodeInfo, even though we know its key.
        if (relay.unansweredStarts >= 2 && (relay.unansweredStarts - 2) % 4 == 0 && nodeInfoModule &&
            nodeInfoModule->sendOurNodeInfo(relay.target, true, relay.channel, true)) {
            if (relay.nodeInfoPushes < UINT16_MAX)
                relay.nodeInfoPushes++;
            LOG_INFO("LoRa OTA: relay target 0x%08x silent, sent it our NodeInfo (%u)", relay.target, relay.nodeInfoPushes);
        }
#endif
        uint8_t f[ota_common::kFrameHeaderLen + 13];
        OtaFrameHeader h{OtaFrameType::Start, relay.session, 0, 0, 0};
        ota_common::frame_header_pack(h, f);
        uint8_t *b = f + ota_common::kFrameHeaderLen;
        putLe16(b, m.block_size);
        putLe16(b + 2, m.block_count);
        putLe32(b + 4, m.payload_length);
        putLe16(b + 8, sizeof(ota_common::Manifest));
        putLe16(b + 10, 64);
        b[12] = relay.dutyPermille; // the target paces its requests to this
        sendTo(relay.target, relay.channel, f, sizeof(f), true);
        relay.lastStartMs = millis();
    }
    if (relay.state == RelayState::Done) {
        if (Throttle::hasElapsed(relay.doneMs, RELAY_VERIFY_WAIT_MS))
            return relayFinish(RelayState::Done); // verified state unknown; the panel can query the target
        if (Throttle::hasElapsed(relay.doneMs, 30 * 1000) &&
            (relay.lastQueryMs == 0 || Throttle::hasElapsed(relay.lastQueryMs, 60 * 1000))) {
            sendSimple(relay.target, relay.channel, static_cast<uint8_t>(LoraOtaExtFrame::Query), relay.session, 0, true);
            relay.lastQueryMs = millis();
        }
        return;
    }
    if (Throttle::hasElapsed(relay.lastRxMs, RELAY_SILENCE_MS))
        relayFinish(RelayState::Timeout);
}

void LoraOtaModule::relayFinish(RelayState s)
{
    if (s == RelayState::Cancelled || s == RelayState::Timeout)
        sendSimple(relay.target, relay.channel, static_cast<uint8_t>(OtaFrameType::Abort), relay.session, 0, true);
    relay.state = s;
    relay.leaves.clear();
    relay.leaves.shrink_to_fit();
    relay.acked.clear();
    relay.acked.shrink_to_fit();
    LOG_INFO("LoRa OTA: relay to 0x%08x finished (%u)", relay.target, (unsigned)s);
    relayReport(true);
    if (relay.textTo && textNotify) {
        char msg[96];
        snprintf(msg, sizeof(msg), "OTA seed !%08x %s %u/%u", relay.target, relayStateName(s), relay.ackedCount,
                 staging.hasManifest() ? (unsigned)staging.manifest().block_count : 0u);
        textNotify(relay.textTo, relay.textKey, msg);
        relay.textTo = 0;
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
    if (!relay.commander)
        return;
    const uint16_t total = staging.hasManifest() ? staging.manifest().block_count : 0;
    uint8_t decile = total ? (uint8_t)(relay.ackedCount * 10 / total) : 0;
    if (!force && decile == relay.lastReportDecile)
        return; // at most ~10 progress reports per session over the multi-hop path
    relay.lastReportDecile = decile;
    sendSeedReport(relay.commander, relay.commanderChannel, relay.target, relay.state, relay.targetPhase, relay.ackedCount, total,
                   relay.targetReject, relay.session);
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
    if (rx)
        keepKey(rxKey);
    if (relayActive())
        keepKey(relayKey);
    relayTick();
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
    return 1000;
}

// ---------- text commands (NodeListCmd)

LoraOtaModule::TextResult LoraOtaModule::textSeed(NodeNum target, NodeNum requester, const uint8_t *key)
{
    if (relayActive())
        return relay.target == target ? TextResult::SameTarget : TextResult::Busy;
    switch (beginRelay(target, 0, TEXT_SEED_DUTY_PERMILLE)) {
    case RelayState::Starting:
        relay.textTo = requester;
        memcpy(relay.textKey, key, sizeof(relay.textKey));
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
    relay.textTo = 0; // the !seed stop reply already tells the admin
    relayFinish(RelayState::Cancelled);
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
                      staging.hasManifest() ? (unsigned)staging.manifest().block_count : 0u);
    if (n < len && (relay.resumes || relay.nodeInfoPushes || keyRestores || rxResumes))
        n += snprintf(out + n, len - n, "\nresumes: seed %u (nodeinfo %u), rx %u; keys restored %u", relay.resumes,
                      relay.nodeInfoPushes, rxResumes, keyRestores);
    if (n < len)
        snprintf(out + n, len - n, "\n!seed duty %u.%u%%", TEXT_SEED_DUTY_PERMILLE / 10, TEXT_SEED_DUTY_PERMILLE % 10);
}

#endif

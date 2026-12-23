#include "LoraOtaHubModule.h"

#if defined(LORA_OTA_HUB)

#include "MeshService.h"
#include "NodeDB.h"
#include "main.h"
#include "mesh/Throttle.h"
#include "modules/NodeInfoModule.h"
#include <cstring>

LoraOtaHubModule *loraOtaHubModule;

using namespace lora_ota;
using ota_common::OtaFrameHeader;
using ota_common::OtaFrameType;

namespace
{
constexpr uint32_t NEIGHBOR_QUERY_INTERVAL_MS = 30 * 1000;
constexpr uint32_t STATUS_JITTER_MIN_MS = 300;
constexpr uint32_t STATUS_JITTER_MAX_MS = 4000;
constexpr uint32_t KEY_REQUEST_INTERVAL_MS = 60 * 1000;
constexpr uint32_t PROBE_RETRY_MS = 20 * 1000;
constexpr uint8_t PROBE_TRIES = 4;
constexpr uint8_t STAGING_READY = 3, STAGING_INSTALLED = 5; // target Status byte 2
constexpr uint32_t DEFAULT_APP_START = 0x26000;

// Board part of an env name (before the first '-'): "rak4631-tiny-router-sht-gps" -> "rak4631". A node accepts any
// variant of its own board (OtaStaging::check), so an admin may switch e.g. sht-gps -> plain by picking the package.
bool sameBoard(const char *a, const char *b)
{
    size_t la = strcspn(a, "-"), lb = strcspn(b, "-");
    la = la > 32 ? 32 : la;
    lb = lb > 32 ? 32 : lb;
    return la == lb && strncmp(a, b, la) == 0;
}

uint32_t up4k(uint32_t v)
{
    return (v + 4095) & ~4095u;
}

// Same rule as the node's OtaStaging::check() and the panel's fit.py: the staged payload sits top-aligned below
// the meta page, must not overlap the running image, and the decompressed image must end below it.
bool fits(const ota_common::Manifest &m, uint32_t imageEnd, uint32_t appStart, uint32_t metaAddr)
{
    if (!metaAddr || m.payload_length >= metaAddr - appStart)
        return false;
    uint32_t staging = metaAddr - up4k(m.payload_length);
    uint32_t running = imageEnd ? up4k(imageEnd) : up4k(appStart + m.output_length);
    return staging >= appStart + m.output_length && staging >= running;
}
} // namespace

LoraOtaHubModule::LoraOtaHubModule()
    : SinglePortModule("loraotahub", meshtastic_PortNum_LORA_OTA_APP), concurrency::OSThread("LoraOtaHub")
{
    store_.load();
    loadAdminKeys();
}

void LoraOtaHubModule::loadAdminKeys()
{
    verifier_ = ota_common::AdminKeyVerifier();
    for (pb_size_t i = 0; i < config.security.admin_key_count; i++)
        if (config.security.admin_key[i].size == 32)
            verifier_.add_key(config.security.admin_key[i].bytes);
}

uint32_t LoraOtaHubModule::busySeq() const
{
    return relay.active() ? source_.package().seq : 0;
}

void LoraOtaHubModule::sendTo(NodeNum to, uint8_t channel, const uint8_t *data, size_t len, bool zeroHop)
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
    if (zeroHop)
        p->hop_limit = 0; // bulk frames never flood
    p->want_ack = false;
    if (zeroHop && relay.active() && relay.hidden && to == relay.target)
        p->via_mqtt = true; // "do not publish", see FEATURE_HIDDEN
    if (len && !loraOtaBulkFrame(data[0]))
        p->priority = meshtastic_MeshPacket_Priority_RESPONSE;
    p->decoded.payload.size = len;
    memcpy(p->decoded.payload.bytes, data, len);
    service->sendToMesh(p);
}

void LoraOtaHubModule::seedSend(NodeNum to, uint8_t channel, const uint8_t *data, size_t len)
{
    sendTo(to, channel, data, len, true);
}

bool LoraOtaHubModule::seedPushNodeInfo(NodeNum to, uint8_t channel)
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

void LoraOtaHubModule::requestKey(NodeNum peer, uint8_t channel)
{
#if !MESHTASTIC_EXCLUDE_PKI
    meshtastic_NodeInfoLite_public_key_t key;
    if (!nodeInfoModule || isBroadcast(peer) || nodeDB->copyPublicKey(peer, key))
        return;
    if (peer == keyAsked && Throttle::isWithinTimespanMs(keyAskedMs, KEY_REQUEST_INTERVAL_MS))
        return;
    LOG_INFO("LoRa OTA hub: no public key for 0x%08x, requesting its NodeInfo", peer);
    if (nodeInfoModule->sendOurNodeInfo(peer, true, channel, true)) {
        keyAsked = peer;
        keyAskedMs = millis();
    }
#else
    (void)peer;
    (void)channel;
#endif
}

bool LoraOtaHubModule::isAdminCommand(const meshtastic_MeshPacket &mp) const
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

// A hub answers Query like a node (so the panel and neighbour discovery see it), with no staged image of its own.
void LoraOtaHubModule::sendStatus(NodeNum to, uint8_t channel, NodeNum via, int8_t viaSnrQ)
{
    uint8_t b[ota_common::kFrameHeaderLen + STATUS_LEN] = {0};
    OtaFrameHeader h{static_cast<OtaFrameType>(LoraOtaExtFrame::Status), 0, 0, 0, 0};
    ota_common::frame_header_pack(h, b);
    uint8_t *p = b + ota_common::kFrameHeaderLen;
    p[0] = STATUS_VERSION;
    loadAdminKeys();
    p[16] = verifier_.key_count();
    p[17] = config.security.admin_key_count;
    p[18] = static_cast<uint8_t>(relay.state);
    p[19] = relay.targetPhase;
    putLe32(p + 20, relay.target);
    strncpy(reinterpret_cast<char *>(p + 32), optstr(APP_ENV), 32);
    strncpy(reinterpret_cast<char *>(p + 64), optstr(APP_VERSION), 48);
    putLe32(p + 116, via);
    p[120] = static_cast<uint8_t>(viaSnrQ);
    auto sat8 = [](uint16_t v) { return static_cast<uint8_t>(v > 255 ? 255 : v); };
    p[STATUS_FEATURES] = FEATURE_SEED_SPEED | FEATURE_HIDDEN;
    p[121] = sat8(keyRestores);
    p[122] = sat8(relay.nodeInfoPushes);
    p[123] = sat8(relay.resumes);
    sendTo(to, channel, b, sizeof(b), false);
}

void LoraOtaHubModule::handleQuery(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n)
{
    NodeNum to = mp.from, via = 0;
    int8_t snrQ = 0;
    if (n >= 4) { // relayed neighbour query: answer the node that asked for it, say whose broadcast we heard
        NodeNum replyTo = getLe32(p);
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

void LoraOtaHubModule::handleQueryNeighbors(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n)
{
    if (!isAdminCommand(mp))
        return;
    if (lastNeighborQueryMs && Throttle::isWithinTimespanMs(lastNeighborQueryMs, NEIGHBOR_QUERY_INTERVAL_MS))
        return;
    lastNeighborQueryMs = millis();
    NodeNum replyTo = n >= 4 ? getLe32(p) : mp.from;
    uint8_t f[ota_common::kFrameHeaderLen + 4];
    OtaFrameHeader h{static_cast<OtaFrameType>(LoraOtaExtFrame::Query), 0, 0, 0, 0};
    ota_common::frame_header_pack(h, f);
    putLe32(f + ota_common::kFrameHeaderLen, replyTo);
    sendTo(NODENUM_BROADCAST, mp.channel, f, sizeof(f), true);
}

void LoraOtaHubModule::sendSeedReport(NodeNum to, uint8_t channel, NodeNum target, RelayState state, uint8_t targetPhase,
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

void LoraOtaHubModule::relayReport(bool force)
{
    if (!relayCtl.commander)
        return;
    const uint16_t total = relay.total();
    uint8_t decile = total ? (uint8_t)(relay.ackedCount * 10 / total) : 0;
    if (!force && decile == relayCtl.lastReportDecile)
        return;
    relayCtl.lastReportDecile = decile;
    sendSeedReport(relayCtl.commander, relayCtl.commanderChannel, relay.target, relay.state, relay.targetPhase, relay.ackedCount,
                   total, relay.targetReject, relay.session);
}

void LoraOtaHubModule::handleSeedTo(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n)
{
    NodeNum target = n >= 4 ? getLe32(p) : 0;
    uint8_t channel = n >= 5 ? p[4] : 0;
    const SeedSpeed speed = n >= 6 ? seedSpeedFrom(p[5]) : SeedSpeed::Normal;
    if (!isAdminCommand(mp)) {
        sendSeedReport(mp.from, mp.channel, target, RelayState::Denied, 0xFF, 0, 0, 0, 0);
        return;
    }
    if (target == 0) { // stop
        if (relay.active())
            relay.finish(RelayState::Cancelled);
        probe.active = false;
        return;
    }
    if (busy() && (relay.active() ? relay.target : probe.target) == target) {
        relayCtl.commander = mp.from;
        relayCtl.commanderChannel = mp.channel;
        relayReport(true);
        return;
    }
    RelayState r = startProbe(target, channel, relayDutyPermille(speed), 0, speed == SeedSpeed::Fast, n >= 6 && (p[5] & SEED_HIDDEN));
    if (r != RelayState::Starting) {
        sendSeedReport(mp.from, mp.channel, target, r, 0xFF, 0, 0, 0, 0);
        return;
    }
    relayCtl.commander = mp.from;
    relayCtl.commanderChannel = mp.channel;
}

RelayState LoraOtaHubModule::startProbe(NodeNum target, uint8_t channel, uint8_t duty, uint32_t seq, bool fast, bool hide)
{
    if (busy())
        return RelayState::Busy;
    if (store_.packages().empty() || target == 0 || target == nodeDB->getNodeNum() || (seq && !store_.find(seq)))
        return RelayState::NoImage;
    relayCtl = RelayCtl{};
    probe = Pending{true, target, channel, duty, 0, 0, seq, fast, hide};
    lastNote[0] = 0;
    requestKey(target, channel);
    setIntervalFromNow(0);
    LOG_INFO("LoRa OTA hub: asking 0x%08x for its board before seeding", target);
    return RelayState::Starting;
}

void LoraOtaHubModule::probeFailed(RelayState s, const char *why)
{
    snprintf(lastNote, sizeof(lastNote), "!%08x: %s", probe.target, why);
    LOG_INFO("LoRa OTA hub: not seeding 0x%08x: %s", probe.target, why);
    probe.active = false;
    if (relayCtl.commander)
        sendSeedReport(relayCtl.commander, relayCtl.commanderChannel, probe.target, s, 0xFF, 0, 0, 0, 0);
    if (relayCtl.textTo && textNotify) {
        char msg[120];
        snprintf(msg, sizeof(msg), "OTA seed !%08x %s: %s", probe.target, relayStateName(s), why);
        textNotify(relayCtl.textTo, relayCtl.textKey, msg);
        relayCtl.textTo = 0;
    }
}

void LoraOtaHubModule::probeAnswered(const uint8_t *p, size_t n)
{
    if (n < 112 || p[0] < 1) {
        probeFailed(RelayState::NoImage, "target Status too old");
        return;
    }
    char env[33] = {0};
    memcpy(env, p + 32, 32);
    const uint8_t stagingState = p[2];
    const uint8_t *heldSha8 = p + 24;
    const uint32_t imageEnd = getLe32(p + 8), metaAddr = getLe32(p + 12);
    const uint32_t appStart = n >= 116 && getLe32(p + 112) ? getLe32(p + 112) : DEFAULT_APP_START;
    const StoredPackage *pick = nullptr;
    char why[72];
    if (probe.seq) { // chosen by the admin: may be older than the newest (a deliberate rollback)
        pick = store_.find(probe.seq);
        if (!pick) {
            probeFailed(RelayState::NoImage, "the chosen package is gone");
            return;
        }
        if (!sameBoard(pick->manifest.env, env)) { // another variant of the same board is fine: the node checks the same
            snprintf(why, sizeof(why), "package is for %.*s, target runs %s", 24, pick->manifest.env, env);
            probeFailed(RelayState::NoImage, why);
            return;
        }
    } else {
        for (const auto &pkg : store_.packages()) { // newest first
            if (strncmp(pkg.manifest.env, env, 32) == 0) {
                pick = &pkg;
                break;
            }
        }
        if (!pick) {
            snprintf(why, sizeof(why), "no package for %s", env);
            probeFailed(RelayState::NoImage, why);
            return;
        }
    }
    const bool same = memcmp(pick->manifest.output_sha256, heldSha8, 8) == 0;
    if (same && (stagingState == STAGING_READY || stagingState == STAGING_INSTALLED)) {
        snprintf(why, sizeof(why), "already holds %.*s", 24, pick->manifest.base_version);
        probeFailed(RelayState::NoImage, why);
        return;
    }
    if (!fits(pick->manifest, imageEnd, appStart, metaAddr)) {
        snprintf(why, sizeof(why), "%.*s does not fit next to its firmware", 24, pick->manifest.base_version);
        probeFailed(RelayState::NoImage, why);
        return;
    }
    source_.set(*pick);
    probe.active = false;
    if (!relay.begin(probe.target, probe.channel, probe.duty, &source_, probe.fast, probe.hide)) {
        probeFailed(RelayState::NoImage, "cannot read the stored package");
        return;
    }
    relayKey.reset(probe.target);
    if (same) // the target is part-way through this very image: it resumes from flash and acks only what it lacks
        relay.baseHave = (uint16_t)(p[4] | p[5] << 8);
    LOG_INFO("LoRa OTA hub: seeding %.*s %.*s to 0x%08x", 32, pick->manifest.env, 48, pick->manifest.base_version, probe.target);
    relayReport(true);
    setIntervalFromNow(0);
}

void LoraOtaHubModule::seedFinished(RelayState s)
{
    relayReport(true);
    snprintf(lastNote, sizeof(lastNote), "!%08x: %s %u/%u", relay.target, relayStateName(s), relay.progress(), relay.total());
    if (relayCtl.textTo && textNotify) {
        char msg[120];
        snprintf(msg, sizeof(msg), "OTA seed !%08x %s %u/%u %.*s", relay.target, relayStateName(s), relay.progress(),
                 relay.total(), 24, source_.manifest().base_version);
        textNotify(relayCtl.textTo, relayCtl.textKey, msg);
        relayCtl.textTo = 0;
    }
}

ProcessMessage LoraOtaHubModule::handleReceived(const meshtastic_MeshPacket &mp)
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
    const uint8_t type = static_cast<uint8_t>(h.type);
    requestKey(mp.from, mp.channel);

    if (type == static_cast<uint8_t>(LoraOtaExtFrame::Query)) {
        handleQuery(mp, body, bodyLen);
    } else if (type == static_cast<uint8_t>(LoraOtaExtFrame::QueryNeighbors)) {
        handleQueryNeighbors(mp, body, bodyLen);
    } else if (type == static_cast<uint8_t>(LoraOtaExtFrame::SeedTo)) {
        handleSeedTo(mp, body, bodyLen);
    } else if (probe.active && mp.from == probe.target && type == static_cast<uint8_t>(LoraOtaExtFrame::Status)) {
        probeAnswered(body, bodyLen);
    } else if (relay.active() && mp.from == relay.target) {
        relayKey.from(mp);
        relay.frame(h, body, bodyLen);
    }
    return ProcessMessage::STOP; // a hub never takes images for itself
}

int32_t LoraOtaHubModule::runOnce()
{
    if (pendingStatus.to && !Throttle::isWithinTimespanMs(pendingStatus.setMs, pendingStatus.delayMs)) {
        PendingStatus s = pendingStatus;
        pendingStatus.to = 0;
        sendStatus(s.to, s.channel, s.via, s.viaSnrQ);
    }
    if (probe.active && (probe.lastQueryMs == 0 || Throttle::hasElapsed(probe.lastQueryMs, PROBE_RETRY_MS))) {
        if (probe.queries >= PROBE_TRIES) {
            probeFailed(RelayState::Timeout, "target does not answer (not a LoRaOTA build?)");
        } else {
            requestKey(probe.target, probe.channel);
            uint8_t f[ota_common::kFrameHeaderLen];
            OtaFrameHeader h{static_cast<OtaFrameType>(LoraOtaExtFrame::Query), 0, 0, 0, 0};
            ota_common::frame_header_pack(h, f);
            sendTo(probe.target, probe.channel, f, sizeof(f), true);
            probe.queries++;
            probe.lastQueryMs = millis();
        }
    }
    if (relay.active() && relayKey.keep() && keyRestores < UINT16_MAX)
        keyRestores++;
    relay.tick();
    return relay.nextTickMs();
}

// ---------- text commands (NodeListCmd)

const char *LoraOtaHubModule::helpText()
{
    return "!ota: packages (#n) and seed status\n!ota 2: older ones\n!seed ID: newest package for ID's board\n!seed #n ID (or sha8 ID): that "
           "package\n!seed stop. All at 2% airtime";
}

const lora_ota::StoredPackage *LoraOtaHubModule::resolve(const char *sel) const
{
    if (*sel == '#')
        sel++;
    char *end = nullptr;
    unsigned long n = strtoul(sel, &end, 10);
    if (end && *end == 0 && strlen(sel) <= 6 && n)
        return store_.find(n);
    const StoredPackage *hit = nullptr; // a sha8 prefix (4+ hex digits), unique among the stored packages
    if (strlen(sel) < 4 || strlen(sel) > 8)
        return nullptr;
    for (const auto &p : store_.packages()) {
        if (strncasecmp(p.sha8().c_str(), sel, strlen(sel)) == 0) {
            if (hit)
                return nullptr;
            hit = &p;
        }
    }
    return hit;
}

LoraOtaHubModule::TextResult LoraOtaHubModule::textSeed(NodeNum target, NodeNum requester, const uint8_t *key, const char *pkg,
                                                        SeedSpeed speed, bool hide)
{
    if (busy())
        return (relay.active() ? relay.target : probe.target) == target ? TextResult::SameTarget : TextResult::Busy;
    uint32_t seq = 0;
    if (pkg) {
        const StoredPackage *p = resolve(pkg);
        if (!p)
            return TextResult::NoPackage;
        seq = p->seq;
    }
    switch (startProbe(target, 0, seedDutyPermille(speed), seq, speed == SeedSpeed::Fast, hide)) {
    case RelayState::Starting:
        relayCtl.textTo = requester;
        memcpy(relayCtl.textKey, key, sizeof(relayCtl.textKey));
        return TextResult::Ok;
    case RelayState::NoImage:
        return TextResult::NoImage;
    default:
        return TextResult::Busy;
    }
}

LoraOtaHubModule::TextResult LoraOtaHubModule::textSeedStop()
{
    if (!busy())
        return TextResult::Idle;
    relayCtl.textTo = 0;
    probe.active = false;
    if (relay.active())
        relay.finish(RelayState::Cancelled);
    return TextResult::Ok;
}

RelayState LoraOtaHubModule::webSeed(NodeNum target, uint32_t seq, SeedSpeed speed, bool hide)
{
    return startProbe(target, 0, seedDutyPermille(speed), seq, speed == SeedSpeed::Fast, hide);
}

bool LoraOtaHubModule::webStop()
{
    return textSeedStop() == TextResult::Ok;
}

bool LoraOtaHubModule::removePackage(uint32_t seq)
{
    if (!seq || busySeq() == seq || (probe.active && probe.seq == seq))
        return false;
    return store_.remove(seq);
}

LoraOtaHubModule::SeedView LoraOtaHubModule::seedView() const
{
    SeedView v;
    v.probing = probe.active;
    v.target = probe.active ? probe.target : relay.target;
    v.state = relay.state;
    v.acked = relay.progress();
    v.total = relay.total();
    v.seq = relay.state != RelayState::Idle ? source_.package().seq : probe.seq;
    v.note = lastNote;
    v.hide = probe.active ? probe.hide : relay.active() && relay.hide;
    v.hidden = v.hide && relay.active() && relay.hidden;
    if (probe.active ? probe.fast : relay.active() && relay.fast)
        v.mode = "fast";
    else if (probe.active ? probe.duty == SLOW_SEED_DUTY_PERMILLE
                          : relay.active() && relay.dutyPermille == SLOW_SEED_DUTY_PERMILLE)
        v.mode = "slow";
    return v;
}

void LoraOtaHubModule::verLine(char *out, size_t len) const
{
    snprintf(out, len, "\nOTA hub %u packages", (unsigned)store_.packages().size());
}

void LoraOtaHubModule::textStatus(char *out, size_t len, unsigned page) const
{
    constexpr size_t PER_PAGE = 3; // what fits one text message
    const auto &pk = store_.packages();
    const size_t pages = pk.empty() ? 1 : (pk.size() + PER_PAGE - 1) / PER_PAGE;
    if (page < 1 || page > pages) {
        snprintf(out, len, "NO PAGE %u (1-%u)", page, (unsigned)pages);
        return;
    }
    const size_t first = (page - 1) * PER_PAGE;
    size_t n = page == 1 ? snprintf(out, len, "OTA hub %u pkgs, %u KB free", (unsigned)pk.size(),
                                    (unsigned)(store_.freeBytes() / 1024))
                         : snprintf(out, len, "OTA hub page %u/%u", page, (unsigned)pages);
    for (size_t i = first; i < pk.size() && i < first + PER_PAGE && n < len; i++)
        n += snprintf(out + n, len - n, "\n#%u %.*s %.*s", (unsigned)pk[i].seq, 32, pk[i].manifest.env, 24,
                      pk[i].manifest.base_version);
    if (n < len && page < pages)
        n += snprintf(out + n, len - n, "\n+%u older: !ota %u", (unsigned)(pk.size() - first - PER_PAGE), page + 1);
    if (page > 1)
        return;
    if (n < len && probe.active)
        n += snprintf(out + n, len - n, "\nseed !%08x asking its board", probe.target);
    else if (n < len && relay.state != RelayState::Idle)
        n += snprintf(out + n, len - n, "\nseed !%08x %s %u/%u", relay.target, relayStateName(relay.state), relay.progress(),
                      (unsigned)relay.total());
    else if (n < len && lastNote[0])
        n += snprintf(out + n, len - n, "\nlast %s", lastNote);
    if (n < len && !probe.active && relay.fast && relay.active())
        n += snprintf(out + n, len - n, " fast %u%% x%u", (unsigned)fastLimitPercent(), relay.repeat);
    else if (n < len && !probe.active && relay.active() && relay.dutyPermille == SLOW_SEED_DUTY_PERMILLE)
        n += snprintf(out + n, len - n, " slow 0.5%%");
    if (n < len && !probe.active && relay.active() && relay.hide)
        n += snprintf(out + n, len - n, relay.hidden ? " hidden" : " not hidden yet");
    if (n < len && (relay.resumes || relay.nodeInfoPushes || keyRestores))
        n += snprintf(out + n, len - n, "\nresumes %u (nodeinfo %u), keys %u", relay.resumes, relay.nodeInfoPushes, keyRestores);
}

#endif

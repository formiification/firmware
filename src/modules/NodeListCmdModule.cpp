#include "configuration.h"
#if !MESHTASTIC_EXCLUDE_NODELISTCMDS && !MESHTASTIC_EXCLUDE_PKI && !MESHTASTIC_EXCLUDE_TEXTMESSAGE
#include "MeshService.h"
#include "MessageStore.h"
#include "NodeDB.h"
#include "NodeListCmdModule.h"
#include "Throttle.h"
#include "UptimeClock.h"
#include "gps/RTC.h"
#include "main.h"
#include "mesh/AdminKeys.h"
#include <algorithm>
#if !MESHTASTIC_EXCLUDE_NODEINFO
#include "modules/NodeInfoModule.h"
#endif

#include "modules/LoraOta/OtaProtocol.h"
#if defined(LORA_OTA_NODE)
#include "modules/LoraOta/LoraOtaModule.h"
#define NODELISTCMD_LORA_OTA 1
using OtaCmdModule = LoraOtaModule;
#define OTA_CMD_MODULE loraOtaModule
#elif defined(LORA_OTA_HUB)
#include "modules/LoraOta/LoraOtaHubModule.h"
#define NODELISTCMD_LORA_OTA 1
using OtaCmdModule = LoraOtaHubModule;
#define OTA_CMD_MODULE loraOtaHubModule
#endif

#ifdef ARCH_NRF52
#include <nrf.h>
#include <nrf_mbr.h>
#include <nrf_sdm.h>
#endif
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

// Worst-case line "\n!xxxxxxxx SSSS 9999d" is 21 bytes; 9 lines plus the header stay under the PKI payload limit.
static constexpr uint16_t ENTRIES_PER_PAGE = 9;
// !directs adds " -20.2" per line (27 bytes worst case), so 6 lines plus the header.
static constexpr uint16_t DIRECTS_PER_PAGE = 6;
// A zero-hop entry older than this is history, not a neighbour we can reach now.
static constexpr uint32_t DIRECTS_MAX_AGE_SECS = 24 * 60 * 60;
// Neighbours sorted per page; MAX_NUM_NODES is a runtime value on PSRAM boards, so the buffer has its own cap.
static constexpr size_t DIRECTS_CAP = 64;
static constexpr uint32_t PAGE_INTERVAL_MS = 6 * 1000;
static constexpr uint32_t LIST_COOLDOWN_MS = 10 * 1000;
static constexpr size_t MAX_REPLY_LEN = 200;

static bool matches(const meshtastic_NodeInfoLite *n, bool favorites)
{
    return favorites ? nodeInfoLiteIsFavorite(n) : nodeInfoLiteIsIgnored(n);
}

// Heard at zero hops over our own radio (an RF SNR on record, not via MQTT) within the last day. Without a
// trusted clock last_heard stays 0, so age cannot be judged: such nodes are listed with age "?".
static bool isDirect(const meshtastic_NodeInfoLite *n)
{
    return n->num != nodeDB->getNodeNum() && n->has_hops_away && n->hops_away == 0 && !nodeInfoLiteViaMqtt(n) &&
           nodeInfoLiteHasSnr(n) && (n->last_heard == 0 || sinceLastSeen(n) < DIRECTS_MAX_AGE_SECS);
}

static size_t countMatching(bool favorites)
{
    size_t count = 0;
    for (size_t i = 0; i < nodeDB->getNumMeshNodes(); i++)
        if (matches(nodeDB->getMeshNodeByIndex(i), favorites))
            count++;
    return count;
}

// NodeDB indices of the direct neighbours, best SNR first; returns how many were stored.
static size_t collectDirects(uint16_t *out, size_t cap)
{
    size_t n = 0;
    for (size_t i = 0; i < nodeDB->getNumMeshNodes() && n < cap; i++)
        if (isDirect(nodeDB->getMeshNodeByIndex(i)))
            out[n++] = (uint16_t)i;
    // Insertion sort: at most a few dozen neighbours.
    for (size_t i = 1; i < n; i++) {
        uint16_t v = out[i];
        float snr = nodeDB->getMeshNodeByIndex(v)->snr;
        size_t j = i;
        for (; j > 0 && nodeDB->getMeshNodeByIndex(out[j - 1])->snr < snr; j--)
            out[j] = out[j - 1];
        out[j] = v;
    }
    return n;
}

static void formatSnr(float snr, char *out, size_t outLen)
{
    long t = lroundf(snr * 10.0f);
    snprintf(out, outLen, "%s%ld.%ld", t < 0 ? "-" : "", labs(t) / 10, labs(t) % 10);
}

static void formatAge(const meshtastic_NodeInfoLite *n, char *out, size_t outLen)
{
    if (n->last_heard == 0) {
        snprintf(out, outLen, "?");
        return;
    }
    uint32_t s = sinceLastSeen(n);
    if (s < 3600)
        snprintf(out, outLen, "%um", (unsigned)(s / 60));
    else if (s < 48 * 3600)
        snprintf(out, outLen, "%uh", (unsigned)(s / 3600));
    else
        snprintf(out, outLen, "%ud", (unsigned)(s / 86400 > 9999 ? 9999 : s / 86400));
}

static void formatShortName(const meshtastic_NodeInfoLite *n, char *out, size_t outLen)
{
    snprintf(out, outLen, "%s", n->short_name);
    for (char *c = out; *c; c++)
        if (*c == ' ' || *c == '\n' || *c == '\r' || *c == '\t')
            *c = '_';
    if (!*out)
        snprintf(out, outLen, "-");
}

// Strip leading blanks and test for an exact, case-insensitive command token; returns the rest or nullptr.
static const char *matchCommand(const char *msg, const char *cmd)
{
    size_t len = strlen(cmd);
    if (strncasecmp(msg, cmd, len) != 0)
        return nullptr;
    char next = msg[len];
    if (next != '\0' && !isspace((unsigned char)next))
        return nullptr;
    msg += len;
    while (*msg && isspace((unsigned char)*msg))
        msg++;
    return msg;
}

// Accepts "!a0eb6cc1" or "a0eb6cc1"; trailing blanks allowed.
static bool parseNodeId(const char *arg, NodeNum &out)
{
    if (*arg == '!')
        arg++;
    if (!isxdigit((unsigned char)*arg))
        return false;
    char *end = nullptr;
    unsigned long v = strtoul(arg, &end, 16);
    if (end - arg > 8)
        return false;
    while (*end && isspace((unsigned char)*end))
        end++;
    if (*end || v == 0)
        return false;
    out = (NodeNum)v;
    return true;
}

NodeListCmdModule *NodeListCmdModule::instance = nullptr;

NodeListCmdModule::NodeListCmdModule()
    : SinglePortModule("nodelistcmd", meshtastic_PortNum_TEXT_MESSAGE_APP), concurrency::OSThread("NodeListCmd")
{
    instance = this;
    setIntervalFromNow(INT32_MAX);
}

void NodeListCmdModule::otaNotify(NodeNum to, const uint8_t *key, const char *text)
{
    if (instance)
        instance->sendText(to, key, text);
}

bool NodeListCmdModule::wantPacket(const meshtastic_MeshPacket *p)
{
    return p->decoded.portnum == ourPortNum && isToUs(p) && !isFromUs(p) && p->pki_encrypted && p->decoded.payload.size > 1 &&
           p->decoded.payload.bytes[0] == '!';
}

ProcessMessage NodeListCmdModule::handleReceived(const meshtastic_MeshPacket &mp)
{
    if (mp.public_key.size != 32 || !AdminKeys::isAuthorized(mp.public_key.bytes))
        return ProcessMessage::CONTINUE;

    char buf[sizeof(mp.decoded.payload.bytes) + 1];
    size_t n = mp.decoded.payload.size;
    memcpy(buf, mp.decoded.payload.bytes, n);
    buf[n] = '\0';

    const char *arg;
    if ((arg = matchCommand(buf, "!list_favorites")))
        startList(mp, ListKind::FAVORITES, arg);
    else if ((arg = matchCommand(buf, "!directs")))
        startList(mp, ListKind::DIRECTS, arg);
    else if ((arg = matchCommand(buf, "!list_ignored")))
        startList(mp, ListKind::IGNORED, arg);
    else if ((arg = matchCommand(buf, "!addfav")))
        handleFlag(mp, ListKind::FAVORITES, true, arg);
    else if ((arg = matchCommand(buf, "!unfav")))
        handleFlag(mp, ListKind::FAVORITES, false, arg);
    else if ((arg = matchCommand(buf, "!addign")))
        handleFlag(mp, ListKind::IGNORED, true, arg);
    else if ((arg = matchCommand(buf, "!unignore")) || (arg = matchCommand(buf, "!unign")))
        handleFlag(mp, ListKind::IGNORED, false, arg);
    else if ((arg = matchCommand(buf, "!nodeinfo")))
        handleNodeInfo(mp, arg);
    else if (matchCommand(buf, "!ver"))
        handleVersion(mp);
    else if ((arg = matchCommand(buf, "!ota")))
        handleOta(mp, "ota", arg);
    else if ((arg = matchCommand(buf, "!seed")))
        handleOta(mp, "seed", arg);
    else if ((arg = matchCommand(buf, "!install")))
        handleOta(mp, "install", arg);
    else if (matchCommand(buf, "!help"))
        sendText(mp.from, mp.public_key.bytes,
                 "!list_favorites|!list_ignored|!directs [page]\n!addfav|!unfav|!addign|!unignore ID\n!nodeinfo ID\n!ver"
#ifdef NODELISTCMD_LORA_OTA
                 "\n!ota help"
#endif
        );

    return ProcessMessage::CONTINUE;
}

size_t NodeListCmdModule::countFor(ListKind kind)
{
    if (kind != ListKind::DIRECTS)
        return countMatching(kind == ListKind::FAVORITES);
    size_t count = 0;
    for (size_t i = 0; i < nodeDB->getNumMeshNodes(); i++)
        if (isDirect(nodeDB->getMeshNodeByIndex(i)))
            count++;
    return count < DIRECTS_CAP ? count : DIRECTS_CAP;
}

uint16_t NodeListCmdModule::perPageFor(ListKind kind)
{
    return kind == ListKind::DIRECTS ? DIRECTS_PER_PAGE : ENTRIES_PER_PAGE;
}

const char *NodeListCmdModule::labelFor(ListKind kind)
{
    return kind == ListKind::FAVORITES ? "FAV" : kind == ListKind::IGNORED ? "IGN" : "DIR";
}

void NodeListCmdModule::startList(const meshtastic_MeshPacket &mp, ListKind kind, const char *arg)
{
    if (lastListFrom == mp.from && lastListMs && Throttle::isWithinTimespanMs(lastListMs, LIST_COOLDOWN_MS)) {
        LOG_INFO("NodeListCmd: list request from 0x%08x rate-limited", mp.from);
        return;
    }
    if (job.active && job.to != mp.from) {
        sendText(mp.from, mp.public_key.bytes, "BUSY, try again later");
        return;
    }

    const size_t total = countFor(kind);
    const uint16_t perPage = perPageFor(kind);
    const uint16_t pages = total ? (total + perPage - 1) / perPage : 1;

    uint16_t first = 0, last = pages - 1;
    if (*arg) {
        char *end = nullptr;
        long page = strtol(arg, &end, 10);
        if (end == arg || page < 1 || page > pages) {
            char msg[48];
            snprintf(msg, sizeof(msg), "%s no page %s (pages=%u)", labelFor(kind), arg, pages);
            sendText(mp.from, mp.public_key.bytes, msg);
            return;
        }
        first = last = (uint16_t)(page - 1);
    }

    lastListFrom = mp.from;
    lastListMs = Time::getMillis();
    LOG_INFO("NodeListCmd: %s pages %u-%u of %u to 0x%08x", labelFor(kind), first + 1, last + 1, pages, mp.from);

    job.active = true;
    job.to = mp.from;
    memcpy(job.key, mp.public_key.bytes, sizeof(job.key));
    job.kind = kind;
    job.nextPage = first;
    job.lastPage = last;
    setIntervalFromNow(0);
}

int32_t NodeListCmdModule::runOnce()
{
    if (!job.active)
        return INT32_MAX;

    const ListKind kind = job.kind;
    const uint16_t perPage = perPageFor(kind);
    // Recounted per page: the list may change between parts, the header shows what this part saw.
    static uint16_t directs[DIRECTS_CAP];
    const size_t total = kind == ListKind::DIRECTS ? collectDirects(directs, DIRECTS_CAP) : countFor(kind);
    const uint16_t pages = total ? (total + perPage - 1) / perPage : 1;

    char out[MAX_REPLY_LEN + 1];
    int len = snprintf(out, sizeof(out), "%s %u/%u n=%u%s", labelFor(kind), job.nextPage + 1, pages, (unsigned)total,
                       getRTCQuality() == RTCQualityNone ? " clk?" : "");

    const size_t skip = (size_t)job.nextPage * perPage;
    size_t seen = 0, listed = 0;
    for (size_t i = 0; listed < perPage; i++) {
        const meshtastic_NodeInfoLite *node;
        if (kind == ListKind::DIRECTS) {
            if (skip + i >= total)
                break;
            node = nodeDB->getMeshNodeByIndex(directs[skip + i]);
        } else {
            if (i >= nodeDB->getNumMeshNodes())
                break;
            node = nodeDB->getMeshNodeByIndex(i);
            if (!matches(node, kind == ListKind::FAVORITES) || seen++ < skip)
                continue;
        }
        char name[sizeof(node->short_name)], age[8], snr[12];
        formatShortName(node, name, sizeof(name));
        formatAge(node, age, sizeof(age));
        int w;
        if (kind == ListKind::DIRECTS) {
            formatSnr(node->snr, snr, sizeof(snr));
            w = snprintf(out + len, sizeof(out) - len, "\n!%08x %s %s %s", node->num, name, snr, age);
        } else {
            w = snprintf(out + len, sizeof(out) - len, "\n!%08x %s %s", node->num, name, age);
        }
        if (w < 0 || (size_t)(len + w) >= sizeof(out))
            break;
        len += w;
        listed++;
    }

    sendText(job.to, job.key, out);

    if (job.nextPage >= job.lastPage || job.nextPage + 1 >= pages) {
        job.active = false;
        return INT32_MAX;
    }
    job.nextPage++;
    return PAGE_INTERVAL_MS;
}

// Never let a remote command ignore us, the requester or another admin: ignored nodes' packets are dropped.
static bool isUnignorable(const meshtastic_MeshPacket &mp, NodeNum num)
{
    if (num == nodeDB->getNodeNum() || num == mp.from)
        return true;
    meshtastic_NodeInfoLite_public_key_t key = {0, {0}};
    return nodeDB->copyPublicKey(num, key) && key.size == 32 && AdminKeys::isAuthorized(key.bytes);
}

void NodeListCmdModule::handleFlag(const meshtastic_MeshPacket &mp, ListKind kind, bool set, const char *arg)
{
    const bool favorites = kind == ListKind::FAVORITES;
    const char *cmd = favorites ? (set ? "addfav" : "unfav") : (set ? "addign" : "unignore");
    const uint32_t mask = favorites ? NODEINFO_BITFIELD_IS_FAVORITE_MASK : NODEINFO_BITFIELD_IS_IGNORED_MASK;
    char msg[64];

    NodeNum num;
    if (!parseNodeId(arg, num)) {
        snprintf(msg, sizeof(msg), "BAD ID %s", arg);
        sendText(mp.from, mp.public_key.bytes, msg);
        return;
    }
    if (set && !favorites && isUnignorable(mp, num)) {
        snprintf(msg, sizeof(msg), "REFUSED addign !%08x (self/admin)", num);
        sendText(mp.from, mp.public_key.bytes, msg);
        return;
    }

    // Like the admin set_ignored_node, an ignore sticks even for a node we have not heard yet.
    meshtastic_NodeInfoLite *node = (set && !favorites) ? nodeDB->getOrCreateMeshNode(num) : nodeDB->getMeshNode(num);
    if (!node) {
        snprintf(msg, sizeof(msg), "NO NODE !%08x", num);
    } else if (matches(node, favorites) == set) {
        snprintf(msg, sizeof(msg), "%s %s !%08x", set ? "ALREADY" : "NOT", favorites ? "FAV" : "IGN", num);
    } else {
        if (set) {
            if (!nodeDB->setProtectedFlag(node, mask, true)) {
                snprintf(msg, sizeof(msg), "FULL %s !%08x: protected-node limit", cmd, num);
                sendText(mp.from, mp.public_key.bytes, msg);
                return;
            }
            if (!favorites) {
                nodeDB->eraseNodeSatellites(node->num);
#if HAS_SCREEN || defined(MESHTASTIC_INCLUDE_NICHE_GRAPHICS)
                messageStore.deleteAllMessagesFromNode(node->num);
#endif
            }
        } else {
            nodeInfoLiteSetBit(node, mask, false);
        }
        nodeDB->saveToDisk(SEGMENT_NODEDATABASE);
#if HAS_SCREEN
        if (screen)
            screen->setFrames(graphics::Screen::FOCUS_PRESERVE);
#endif
        LOG_INFO("NodeListCmd: %s 0x%08x by 0x%08x", cmd, num, mp.from);
        snprintf(msg, sizeof(msg), "OK %s !%08x", cmd, num);
    }
    sendText(mp.from, mp.public_key.bytes, msg);
}

void NodeListCmdModule::handleNodeInfo(const meshtastic_MeshPacket &mp, const char *arg)
{
    char msg[64];
    NodeNum num;
    if (!parseNodeId(arg, num) || num == nodeDB->getNodeNum() || num == NODENUM_BROADCAST) {
        snprintf(msg, sizeof(msg), "BAD ID %s", arg);
    }
#if MESHTASTIC_EXCLUDE_NODEINFO
    else {
        snprintf(msg, sizeof(msg), "NO NODEINFO MODULE");
    }
#else
    else if (!nodeInfoModule) {
        snprintf(msg, sizeof(msg), "NO NODEINFO MODULE");
    } else if (nodeInfoModule->sendOurNodeInfo(num, true, 0, true)) {
        LOG_INFO("NodeListCmd: nodeinfo to 0x%08x by 0x%08x", num, mp.from);
        snprintf(msg, sizeof(msg), "OK nodeinfo -> !%08x, reply requested", num);
    } else {
        // sendOurNodeInfo() holds back a repeat within 60 s and any send above the channel-utilisation cap.
        snprintf(msg, sizeof(msg), "SKIP nodeinfo -> !%08x (sent <60s ago or channel busy)", num);
    }
#endif
    sendText(mp.from, mp.public_key.bytes, msg);
}

#ifdef ARCH_NRF52
// Adafruit/OTAFIX bootloaders embed INFO_UF2 ("UF2 Bootloader <version> lib/..."); copy the version token.
static void bootloaderString(char *out, size_t outLen)
{
    static const char tag[] = "UF2 Bootloader ";
    const size_t tagLen = sizeof(tag) - 1;
    uint32_t start = NRF_UICR->NRFFW[0], end = 0xFE000; // bootloader up to the MBR params page
    snprintf(out, outLen, "unknown");
    if (start == 0xFFFFFFFF || start >= end)
        return;
    const char *p = reinterpret_cast<const char *>(start), *last = reinterpret_cast<const char *>(end - tagLen);
    for (; p < last; p++) {
        if (*p != 'U' || memcmp(p, tag, tagLen) != 0)
            continue;
        p += tagLen;
        size_t n = 0;
        while (n + 1 < outLen && p + n < reinterpret_cast<const char *>(end) && p[n] > ' ' && p[n] < 0x7F)
            n++;
        memcpy(out, p, n);
        out[n] = '\0';
        return;
    }
}
#endif

void NodeListCmdModule::handleVersion(const meshtastic_MeshPacket &mp)
{
    char msg[MAX_REPLY_LEN];
    size_t n = 0;
#ifdef ARCH_NRF52
    char bl[48];
    bootloaderString(bl, sizeof(bl));
    uint32_t sdv = SD_VERSION_GET(MBR_SIZE);
    n += snprintf(msg + n, sizeof(msg) - n, "BL %s (0x%06lx) @0x%05lx\nSD FWID 0x%04x", bl, (unsigned long)bootloaderVersion,
                  (unsigned long)NRF_UICR->NRFFW[0], SD_FWID_GET(MBR_SIZE));
    if (sdv != SDM_INFO_FIELD_INVALID)
        n += snprintf(msg + n, sizeof(msg) - n, " v%lu.%lu.%lu", (unsigned long)(sdv / 1000000),
                      (unsigned long)(sdv / 1000 % 1000), (unsigned long)(sdv % 1000));
    n += snprintf(msg + n, sizeof(msg) - n, "\n");
#endif
    n += snprintf(msg + n, sizeof(msg) - n, "FW %s @%s %s\n", optstr(APP_VERSION), optstr(APP_COMMIT), optstr(APP_ENV));
    uint32_t up = Time::getUptimeSecs();
    n += snprintf(msg + n, sizeof(msg) - n, "up %lud %02luh%02lum", (unsigned long)(up / 86400), (unsigned long)(up / 3600 % 24),
                  (unsigned long)(up / 60 % 60));
#ifdef ARCH_ESP32
    snprintf(msg + n, sizeof(msg) - n, ", boots %lu", (unsigned long)myNodeInfo.reboot_count);
#elif defined(ARCH_NRF52)
    // nRF52 keeps no boot counter; RESETREAS (cached by the core) says why it last restarted.
    uint32_t why = readResetReason();
    const char *cause = why & 0x1       ? "pin"
                        : why & 0x2     ? "watchdog"
                        : why & 0x4     ? "soft"
                        : why & 0x8     ? "lockup"
                        : why & 0x10000 ? "wake"
                                        : "power-on";
    n += snprintf(msg + n, sizeof(msg) - n, ", reset %s", cause);
#endif
#ifdef NODELISTCMD_LORA_OTA
    if (OTA_CMD_MODULE && n < sizeof(msg))
        OTA_CMD_MODULE->verLine(msg + n, sizeof(msg) - n);
#endif
    sendText(mp.from, mp.public_key.bytes, msg);
}

void NodeListCmdModule::handleOta(const meshtastic_MeshPacket &mp, const char *cmd, const char *arg)
{
#ifndef NODELISTCMD_LORA_OTA
    (void)cmd;
    (void)arg;
    sendText(mp.from, mp.public_key.bytes, "LoRaOTA not supported on this build");
#else
    char msg[MAX_REPLY_LEN];
    if (!OTA_CMD_MODULE) {
        sendText(mp.from, mp.public_key.bytes, "LoRaOTA not running");
        return;
    }
    OTA_CMD_MODULE->setTextNotify(&NodeListCmdModule::otaNotify);
    using R = OtaCmdModule::TextResult;

    if (!strcmp(cmd, "ota")) {
        if (matchCommand(arg, "help"))
            sendText(mp.from, mp.public_key.bytes, OtaCmdModule::helpText());
        else {
#if defined(LORA_OTA_HUB)
            OTA_CMD_MODULE->textStatus(msg, sizeof(msg), std::max(1UL, strtoul(arg, nullptr, 10))); // !ota 2: older packages
#else
            OTA_CMD_MODULE->textStatus(msg, sizeof(msg));
#endif
            sendText(mp.from, mp.public_key.bytes, msg);
        }
        return;
    }

    if (!strcmp(cmd, "seed")) {
        if (matchCommand(arg, "stop")) {
            sendText(mp.from, mp.public_key.bytes,
                     OTA_CMD_MODULE->textSeedStop() == R::Ok ? "OK seed stopped" : "NO seed running");
            return;
        }
        // Trailing options, in any order (not in !help): "fast" up to 9 % airtime, 40 % with override_duty_cycle; "slow"
        // 0.5 %; "hidden" keeps the frames off MQTT once the target says it takes them
        using lora_ota::SeedSpeed;
        char seedArg[64];
        strlcpy(seedArg, arg, sizeof(seedArg));
        SeedSpeed speed = SeedSpeed::Normal;
        bool hide = false;
        for (size_t end = strlen(seedArg);;) {
            while (end && isspace((unsigned char)seedArg[end - 1]))
                seedArg[--end] = 0;
            size_t word = end;
            while (word && !isspace((unsigned char)seedArg[word - 1]))
                word--;
            if (!word) // the first word is never an option
                break;
            if (!strcasecmp(seedArg + word, "fast"))
                speed = SeedSpeed::Fast;
            else if (!strcasecmp(seedArg + word, "slow"))
                speed = SeedSpeed::Slow;
            else if (!strcasecmp(seedArg + word, "hidden"))
                hide = true;
            else
                break;
            seedArg[end = word] = 0;
        }
        arg = seedArg;
        char pkg[12] = {0}; // hub: "!seed <#n|sha8> ID" picks a stored package
#if defined(LORA_OTA_HUB)
        const char *sp = strchr(arg, ' ');
        if (sp) {
            size_t l = std::min<size_t>(sp - arg, sizeof(pkg) - 1);
            memcpy(pkg, arg, l);
            arg = sp;
            while (*arg && isspace((unsigned char)*arg))
                arg++;
        }
#endif
        NodeNum num;
        if (!parseNodeId(arg, num) || num == nodeDB->getNodeNum() || num == NODENUM_BROADCAST) {
            snprintf(msg, sizeof(msg), "BAD ID %s", arg);
            sendText(mp.from, mp.public_key.bytes, msg);
            return;
        }
        const meshtastic_NodeInfoLite *node = nodeDB->getMeshNode(num);
        if (!node || !isDirect(node)) {
            snprintf(msg, sizeof(msg), "NOT DIRECT !%08x (see !directs)", num);
            sendText(mp.from, mp.public_key.bytes, msg);
            return;
        }
#if defined(LORA_OTA_HUB)
        const auto res = OTA_CMD_MODULE->textSeed(num, mp.from, mp.public_key.bytes, pkg[0] ? pkg : nullptr, speed, hide);
#else
        const auto res = OTA_CMD_MODULE->textSeed(num, mp.from, mp.public_key.bytes, speed, hide);
#endif
        switch (res) {
        case R::Ok:
            if (speed == SeedSpeed::Fast)
                snprintf(msg, sizeof(msg), "OK seeding !%08x fast%s at %u%% airtime; result follows. !ota shows progress", num,
                         hide ? " hidden" : "", (unsigned)lora_ota::fastLimitPercent());
            else
                snprintf(msg, sizeof(msg), "OK seeding !%08x%s at %s airtime; result follows. !ota shows progress", num,
                         hide ? " hidden" : "", speed == SeedSpeed::Slow ? "0.5%" : "2%");
            break;
        case R::SameTarget:
            snprintf(msg, sizeof(msg), "ALREADY seeding !%08x", num);
            break;
        case R::NoImage:
            snprintf(msg, sizeof(msg), "NO IMAGE to seed (needs a ready or installed one, see !ota)");
            break;
#if defined(LORA_OTA_HUB)
        case R::NoPackage:
            snprintf(msg, sizeof(msg), "NO PACKAGE %s (see !ota for #n, or a unique sha8 prefix)", pkg);
            break;
#endif
        default:
            snprintf(msg, sizeof(msg), "BUSY (another transfer or seed running, see !ota)");
            break;
        }
        sendText(mp.from, mp.public_key.bytes, msg);
        return;
    }

    // install
    switch (OTA_CMD_MODULE->textInstall()) {
    case R::Ok:
        sendText(mp.from, mp.public_key.bytes, "OK installing, rebooting in a few seconds");
        break;
    case R::Installed:
        sendText(mp.from, mp.public_key.bytes, "ALREADY installed (running this image)");
        break;
    case R::NotReady:
        sendText(mp.from, mp.public_key.bytes, "NOT READY (image incomplete or unverified, see !ota)");
        break;
    case R::Unsupported:
        sendText(mp.from, mp.public_key.bytes, "NOT HERE: a LoRaOTA hub only stores packages for other boards");
        break;
    default:
        sendText(mp.from, mp.public_key.bytes, "BUSY (transfer or seed running, see !ota)");
        break;
    }
#endif
}

void NodeListCmdModule::sendText(NodeNum to, const uint8_t *key, const char *text)
{
    meshtastic_MeshPacket *p = allocDataPacket();
    if (!p)
        return;
    p->to = to;
    p->channel = 0;
    p->want_ack = true;
    // Force PKI to the key that authorized the request, so a reply never falls back to a channel PSK.
    p->pki_encrypted = true;
    p->public_key.size = 32;
    memcpy(p->public_key.bytes, key, 32);
    size_t len = strnlen(text, sizeof(p->decoded.payload.bytes));
    memcpy(p->decoded.payload.bytes, text, len);
    p->decoded.payload.size = len;
    service->sendToMesh(p);
}

#endif

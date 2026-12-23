// HTTP side of the LoRa OTA hub:
//   GET    /loraota                       the web page (LoraOtaHubPage.h)
//   POST   /api/v1/loraota/package        body = a signed package (.pkg; the page cuts it out of a seed-ota .zip)
//   GET    /api/v1/loraota/packages       JSON catalog
//   GET    /api/v1/loraota/status         catalog + seed state + direct neighbours
//   DELETE /api/v1/loraota/package?seq=N
//   POST   /api/v1/loraota/seed?target=!xxxxxxxx[&seq=N][&speed=fast|slow][&hidden=1]   (else 2 % airtime; seq 0 = newest for the target's board)
//   POST   /api/v1/loraota/seed/stop
// Anyone on the LAN can upload, as with the rest of the device web API, but a package is kept only if it is signed
// by one of this node's admin keys and its payload matches the manifest.
#include "LoraOtaHubModule.h"

#if defined(LORA_OTA_HUB) && HAS_WIFI && !MESHTASTIC_EXCLUDE_WEBSERVER

#include "LoraOtaHubHttp.h"
#include "LoraOtaHubPage.h"
#include "NodeDB.h"
#include "esp_task_wdt.h"
#include <HTTPRequest.hpp>
#include <HTTPResponse.hpp>
#include <HTTPSServer.hpp>
#include <HTTPServer.hpp>
#include <algorithm>
#include <string>
#include <vector>

using namespace httpsserver;

namespace
{
void reply(HTTPResponse *res, int code, const std::string &json)
{
    res->setStatusCode(code);
    res->setHeader("Content-Type", "application/json");
    res->setHeader("Access-Control-Allow-Origin", "*");
    res->print(json.c_str());
}

std::string str(const char *s, size_t max)
{
    return std::string(s, strnlen(s, max));
}

// JSON string literal: quotes, backslashes and control characters escaped, UTF-8 passed through.
std::string jstr(const std::string &in)
{
    std::string o = "\"";
    for (unsigned char c : in) {
        if (c == '"' || c == '\\') {
            o += '\\';
            o += (char)c;
        } else if (c < 0x20) {
            char b[8];
            snprintf(b, sizeof(b), "\\u%04x", c);
            o += b;
        } else {
            o += (char)c;
        }
    }
    return o + "\"";
}

bool param(HTTPRequest *req, const char *name, std::string &v)
{
    return req->getParams()->getQueryParameter(name, v);
}

std::string pkgJson(const lora_ota::StoredPackage &p)
{
    char b[200];
    snprintf(b, sizeof(b), "{\"seq\":%u,\"env\":\"%s\",\"version\":\"%s\",\"sha8\":\"%s\",\"size\":%u,\"blocks\":%u}",
             (unsigned)p.seq, str(p.manifest.env, 32).c_str(), str(p.manifest.base_version, 48).c_str(), p.sha8().c_str(),
             (unsigned)p.fileSize, (unsigned)p.manifest.block_count);
    return b;
}

void handleUpload(HTTPRequest *req, HTTPResponse *res)
{
    if (!loraOtaHubModule)
        return reply(res, 503, "{\"error\":\"hub not running\"}");
    lora_ota::OtaPackageStore &store = loraOtaHubModule->store();
    const size_t length = req->getContentLength();
    std::string err;
    if (!store.begin(length, loraOtaHubModule->busySeq(), err))
        return reply(res, 413, "{\"error\":\"" + err + "\"}");
    static uint8_t buf[4096]; // static: keep it off the loop task's stack
    size_t got = 0;
    uint32_t lastData = millis();
    while (got < length && !req->requestComplete()) {
        size_t n = req->readBytes(buf, sizeof(buf));
        if (n == 0) { // nothing buffered yet: the client is still sending
            if (millis() - lastData > 10000)
                break;
            delay(2);
            continue;
        }
        lastData = millis();
        if (!store.write(buf, n)) {
            store.abort();
            return reply(res, 400, "{\"error\":\"body longer than Content-Length or write failed\"}");
        }
        got += n;
        esp_task_wdt_reset();
    }
    if (got != length) {
        store.abort();
        return reply(res, 400, "{\"error\":\"body shorter than Content-Length\"}");
    }
    loraOtaHubModule->loadAdminKeys(); // keys may have changed via admin since boot
    const lora_ota::StoredPackage *p = nullptr;
    bool duplicate = false;
    if (!store.commit(loraOtaHubModule->verifier(), p, duplicate, err))
        return reply(res, 422, "{\"error\":\"" + err + "\"}");
    reply(res, duplicate ? 200 : 201,
          std::string("{\"stored\":") + (duplicate ? "false" : "true") + ",\"package\":" + pkgJson(*p) + "}");
}

void handleList(HTTPRequest *req, HTTPResponse *res)
{
    (void)req;
    if (!loraOtaHubModule)
        return reply(res, 503, "{\"error\":\"hub not running\"}");
    const auto &store = loraOtaHubModule->store();
    std::string j = "{\"free\":" + std::to_string(store.freeBytes()) + ",\"packages\":[";
    bool first = true;
    for (const auto &p : store.packages()) {
        j += (first ? "" : ",") + pkgJson(p);
        first = false;
    }
    reply(res, 200, j + "]}");
}
void handlePage(HTTPRequest *req, HTTPResponse *res)
{
    (void)req;
    res->setHeader("Content-Type", "text/html; charset=utf-8");
    res->setHeader("Cache-Control", "no-cache");
    res->print(LORA_OTA_HUB_PAGE);
}

// Zero-hop RF neighbours heard in the last day, best SNR first (as !directs).
std::string neighboursJson()
{
    std::vector<const meshtastic_NodeInfoLite *> v;
    for (size_t i = 0; i < nodeDB->getNumMeshNodes(); i++) {
        const meshtastic_NodeInfoLite *n = nodeDB->getMeshNodeByIndex(i);
        if (n->num != nodeDB->getNodeNum() && n->has_hops_away && n->hops_away == 0 && !nodeInfoLiteViaMqtt(n) &&
            nodeInfoLiteHasSnr(n) && (n->last_heard == 0 || sinceLastSeen(n) < 24 * 60 * 60))
            v.push_back(n);
    }
    std::sort(v.begin(), v.end(),
              [](const meshtastic_NodeInfoLite *a, const meshtastic_NodeInfoLite *b) { return a->snr > b->snr; });
    std::string j = "[";
    for (size_t i = 0; i < v.size() && i < 64; i++) {
        char id[12], snr[12];
        snprintf(id, sizeof(id), "!%08x", v[i]->num);
        snprintf(snr, sizeof(snr), "%.1f", v[i]->snr);
        j += (i ? "," : "") + std::string("{\"id\":\"") + id +
             "\",\"name\":" + jstr(nodeInfoLiteHasUser(v[i]) ? v[i]->long_name : "") + ",\"snr\":" + snr + "}";
    }
    return j + "]";
}

void handleStatus(HTTPRequest *req, HTTPResponse *res)
{
    (void)req;
    if (!loraOtaHubModule)
        return reply(res, 503, "{\"error\":\"hub not running\"}");
    const auto &store = loraOtaHubModule->store();
    std::string j = "{\"node\":{\"id\":";
    char id[12];
    snprintf(id, sizeof(id), "!%08x", nodeDB->getNodeNum());
    const meshtastic_NodeInfoLite *me = nodeDB->getMeshNode(nodeDB->getNodeNum());
    j += jstr(id) + ",\"name\":" + jstr(me ? me->long_name : "") + ",\"version\":" + jstr(optstr(APP_VERSION)) + "}";
    j += ",\"free\":" + std::to_string(store.freeBytes()) + ",\"packages\":[";
    bool first = true;
    for (const auto &p : store.packages()) {
        j += (first ? "" : ",") + pkgJson(p);
        first = false;
    }
    const LoraOtaHubModule::SeedView s = loraOtaHubModule->seedView();
    char tgt[12];
    snprintf(tgt, sizeof(tgt), "!%08x", s.target);
    j += "],\"seed\":{\"probing\":" + std::string(s.probing ? "true" : "false") + ",\"target\":" + jstr(tgt) +
         ",\"state\":" + jstr(lora_ota::relayStateName(s.state)) + ",\"acked\":" + std::to_string(s.acked) +
         ",\"total\":" + std::to_string(s.total) + ",\"seq\":" + std::to_string(s.seq) + ",\"note\":" + jstr(s.note) + ",\"mode\":" + jstr(s.mode) +
         ",\"hide\":" + (s.hide ? "true" : "false") + ",\"hidden\":" + (s.hidden ? "true" : "false") +
         "},\"fast_percent\":" + std::to_string((unsigned)lora_ota::fastLimitPercent());
    reply(res, 200, j + ",\"neighbours\":" + neighboursJson() + "}");
}

void handleDelete(HTTPRequest *req, HTTPResponse *res)
{
    std::string v;
    if (!loraOtaHubModule || !param(req, "seq", v))
        return reply(res, 400, "{\"error\":\"seq missing\"}");
    if (!loraOtaHubModule->removePackage(strtoul(v.c_str(), nullptr, 10)))
        return reply(res, 409, "{\"error\":\"no such package, or a seed is using it\"}");
    reply(res, 200, "{\"ok\":true}");
}

void handleSeed(HTTPRequest *req, HTTPResponse *res)
{
    std::string t, q;
    if (!loraOtaHubModule || !param(req, "target", t))
        return reply(res, 400, "{\"error\":\"target missing\"}");
    const char *ts = t.c_str();
    if (*ts == '!')
        ts++;
    NodeNum target = strtoul(ts, nullptr, 16);
    uint32_t seq = param(req, "seq", q) ? strtoul(q.c_str(), nullptr, 10) : 0;
    lora_ota::SeedSpeed speed = lora_ota::SeedSpeed::Normal;
    if (param(req, "speed", q))
        speed = q == "fast" ? lora_ota::SeedSpeed::Fast : q == "slow" ? lora_ota::SeedSpeed::Slow : speed;
    const bool hide = param(req, "hidden", q) && q == "1";
    RelayState r = loraOtaHubModule->webSeed(target, seq, speed, hide);
    if (r != RelayState::Starting)
        return reply(res, 409,
                     "{\"error\":" + jstr(r == RelayState::Busy ? "busy: a seed is running" : "no such package or target") + "}");
    reply(res, 200, "{\"ok\":true}");
}

void handleStop(HTTPRequest *req, HTTPResponse *res)
{
    (void)req;
    reply(res, 200, std::string("{\"stopped\":") + (loraOtaHubModule && loraOtaHubModule->webStop() ? "true" : "false") + "}");
}
} // namespace

void loraOtaHubRegisterHttp(HTTPServer *insecureServer, HTTPSServer *secureServer)
{
    ResourceNode *nodes[] = {
        new ResourceNode("/loraota", "GET", &handlePage),
        new ResourceNode("/api/v1/loraota/package", "POST", &handleUpload),
        new ResourceNode("/api/v1/loraota/package", "DELETE", &handleDelete),
        new ResourceNode("/api/v1/loraota/packages", "GET", &handleList),
        new ResourceNode("/api/v1/loraota/status", "GET", &handleStatus),
        new ResourceNode("/api/v1/loraota/seed", "POST", &handleSeed),
        new ResourceNode("/api/v1/loraota/seed/stop", "POST", &handleStop),
    };
    for (ResourceNode *n : nodes) {
        secureServer->registerNode(n);
        insecureServer->registerNode(n);
    }
}

#endif

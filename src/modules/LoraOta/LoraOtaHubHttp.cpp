// HTTP side of the LoRa OTA hub:
//   POST /api/v1/loraota/package   body = a signed package (.pkg as built by the panel / seed_pkg.py)
//   GET  /api/v1/loraota/packages  JSON catalog
// Anyone on the LAN can upload, as with the rest of the device web API, but a package is kept only if it is signed
// by one of this node's admin keys and its payload matches the manifest.
#include "LoraOtaHubModule.h"

#if defined(LORA_OTA_HUB) && HAS_WIFI && !MESHTASTIC_EXCLUDE_WEBSERVER

#include "LoraOtaHubHttp.h"
#include "esp_task_wdt.h"
#include <HTTPRequest.hpp>
#include <HTTPResponse.hpp>
#include <HTTPSServer.hpp>
#include <HTTPServer.hpp>
#include <string>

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
    uint8_t buf[1024];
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
} // namespace

void loraOtaHubRegisterHttp(HTTPServer *insecureServer, HTTPSServer *secureServer)
{
    ResourceNode *upload = new ResourceNode("/api/v1/loraota/package", "POST", &handleUpload);
    ResourceNode *list = new ResourceNode("/api/v1/loraota/packages", "GET", &handleList);
    secureServer->registerNode(upload);
    secureServer->registerNode(list);
    insecureServer->registerNode(upload);
    insecureServer->registerNode(list);
}

#endif

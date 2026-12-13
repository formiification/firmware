#pragma once
#include "OtaProtocol.h"

#if defined(LORA_OTA_HUB) && HAS_WIFI && !MESHTASTIC_EXCLUDE_WEBSERVER
namespace httpsserver
{
class HTTPServer;
class HTTPSServer;
} // namespace httpsserver

// Adds the hub's package upload and catalog routes (called from registerHandlers before the catch-all route).
void loraOtaHubRegisterHttp(httpsserver::HTTPServer *insecureServer, httpsserver::HTTPSServer *secureServer);
#endif

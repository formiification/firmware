#pragma once
// LoRa OTA hub (ESP32 with WiFi, e.g. Heltec V4): keeps signed LoRa OTA packages for other boards (uploaded over
// HTTP, see LoraOtaHubHttp.cpp) and seeds them to 0-hop neighbours on command (panel SeedTo or !seed). Before
// seeding it asks the target for its Status and picks the newest stored package for the target's board that fits
// next to its running image and that it does not already hold. It never installs anything itself.

#include "OtaProtocol.h"

#if defined(LORA_OTA_HUB)

#include "OtaPackageStore.h"
#include "OtaSeeder.h"
#include "SinglePortModule.h"
#include "concurrency/OSThread.h"
#include "ota_common/admin_key_verifier.h"
#include "ota_common/transport.h"

class LoraOtaHubModule : public SinglePortModule, private concurrency::OSThread, private lora_ota::SeederHost
{
  public:
    LoraOtaHubModule();

    // Text-command entry points (NodeListCmd !ota/!seed/!install), same contract as LoraOtaModule.
    enum class TextResult : uint8_t { Ok, Busy, NoImage, NotReady, Installed, SameTarget, Idle, Unsupported, NoPackage };
    using TextNotify = void (*)(NodeNum to, const uint8_t *key, const char *text);
    void setTextNotify(TextNotify fn) { textNotify = fn; }
    // pkg: a package number from !ota ("3" or "#3") or a sha8 prefix; nullptr = newest for the target's board.
    TextResult textSeed(NodeNum target, NodeNum requester, const uint8_t *key, const char *pkg = nullptr,
                        lora_ota::SeedSpeed speed = lora_ota::SeedSpeed::Normal, bool hide = false);
    TextResult textSeedStop();
    TextResult textInstall() { return TextResult::Unsupported; }
    void textStatus(char *out, size_t len, unsigned page = 1) const; // page 2 and up: older packages only
    void verLine(char *out, size_t len) const; // the !ver line
    static const char *helpText();

    // Web page / HTTP API (LoraOtaHubHttp.cpp)
    lora_ota::OtaPackageStore &store() { return store_; }
    // seq 0 = newest for the target's board; 2 % airtime at normal speed
    RelayState webSeed(NodeNum target, uint32_t seq, lora_ota::SeedSpeed speed = lora_ota::SeedSpeed::Normal, bool hide = false);
    bool webStop();
    bool removePackage(uint32_t seq); // false if unknown or in use by a seed
    struct SeedView {
        bool probing = false;
        NodeNum target = 0;
        RelayState state = RelayState::Idle;
        uint16_t acked = 0, total = 0;
        uint32_t seq = 0;
        const char *note = "";
        const char *mode = ""; // "fast", "slow" or empty
        bool hide = false, hidden = false;
    };
    SeedView seedView() const;
    uint32_t busySeq() const; // package a seed is using (kept when making room)
    void loadAdminKeys();
    const ota_common::AdminKeyVerifier &verifier() const { return verifier_; }

  protected:
    ProcessMessage handleReceived(const meshtastic_MeshPacket &mp) override;
    int32_t runOnce() override;

  private:
    // A seed is ordered, then the target is asked for its Status before a package is chosen.
    struct Pending {
        bool active = false;
        NodeNum target = 0;
        uint8_t channel = 0;
        uint8_t duty = 0;
        uint8_t queries = 0;
        uint32_t lastQueryMs = 0;
        uint32_t seq = 0; // a package chosen by the admin, 0 = newest for the target's board
        bool fast = false;
        bool hide = false;
    } probe;
    struct RelayCtl {
        NodeNum commander = 0;
        uint8_t commanderChannel = 0;
        uint8_t lastReportDecile = 0;
        NodeNum textTo = 0;
        uint8_t textKey[32] = {0};
    } relayCtl;

    void sendTo(NodeNum to, uint8_t channel, const uint8_t *data, size_t len, bool zeroHop);
    void sendStatus(NodeNum to, uint8_t channel, NodeNum via = 0, int8_t viaSnrQ = 0);
    void handleQuery(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n);
    void handleQueryNeighbors(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n);
    void handleSeedTo(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n);
    void sendSeedReport(NodeNum to, uint8_t channel, NodeNum target, RelayState state, uint8_t targetPhase, uint16_t acked,
                        uint16_t total, uint8_t reject, uint8_t session);
    bool isAdminCommand(const meshtastic_MeshPacket &mp) const;
    void requestKey(NodeNum peer, uint8_t channel);
    RelayState startProbe(NodeNum target, uint8_t channel, uint8_t duty, uint32_t seq = 0, bool fast = false, bool hide = false);
    const lora_ota::StoredPackage *resolve(const char *sel) const;
    void probeAnswered(const uint8_t *status, size_t n);
    void probeFailed(RelayState s, const char *why);
    void relayReport(bool force);
    bool busy() const { return probe.active || relay.active(); }

    // SeederHost
    void seedSend(NodeNum to, uint8_t channel, const uint8_t *data, size_t len) override;
    void seedNeedKey(NodeNum to, uint8_t channel) override { requestKey(to, channel); }
    bool seedPushNodeInfo(NodeNum to, uint8_t channel) override;
    void seedProgress(bool force) override { relayReport(force); }
    void seedFinished(RelayState s) override;

    lora_ota::OtaPackageStore store_;
    lora_ota::PackageFileSource source_;
    lora_ota::Seeder relay{*this};
    lora_ota::KeyGuard relayKey;
    ota_common::AdminKeyVerifier verifier_;
    TextNotify textNotify = nullptr;
    char lastNote[80] = {0}; // why the last seed did not start (shown by !ota)
    uint16_t keyRestores = 0;
    NodeNum keyAsked = 0;
    uint32_t keyAskedMs = 0;
    uint32_t lastNeighborQueryMs = 0;
    struct PendingStatus {
        NodeNum to = 0;
        uint8_t channel = 0;
        NodeNum via = 0;
        int8_t viaSnrQ = 0;
        uint32_t setMs = 0;
        uint32_t delayMs = 0;
    } pendingStatus;
};

extern LoraOtaHubModule *loraOtaHubModule;

#endif

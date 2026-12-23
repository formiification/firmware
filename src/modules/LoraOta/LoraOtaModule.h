#pragma once
#include "configuration.h"

#include "OtaProtocol.h"

#if defined(LORA_OTA_NODE)

#include "OtaSeeder.h"
#include "OtaStaging.h"
#include "SinglePortModule.h"
#include "concurrency/OSThread.h"
#include "ota_common/admin_key_verifier.h"
#include "ota_common/merkle.h"
#include "ota_common/transport.h"
#include <memory>
#include <vector>

class LoraOtaModule : public SinglePortModule,
                      private concurrency::OSThread,
                      private ota_common::IFrameOut,
                      private lora_ota::SeederHost
{
  public:
    /// Read-only view of the staged image, for status text (NodeListCmd !ver).
    const lora_ota::OtaStaging &stagingView() const { return staging; }

    // Text-command entry points (NodeListCmd !ota/!seed/!install). The caller has already checked that the
    // request is a PKI DM from an admin key; replies and the end-of-seed notice go back as PKI text.
    enum class TextResult : uint8_t { Ok, Busy, NoImage, NotReady, Installed, SameTarget, Idle, Unsupported };
    using TextNotify = void (*)(NodeNum to, const uint8_t *key, const char *text);
    void setTextNotify(TextNotify fn) { textNotify = fn; }
    TextResult textSeed(NodeNum target, NodeNum requester, const uint8_t *key,
                        lora_ota::SeedSpeed speed = lora_ota::SeedSpeed::Normal, bool hide = false);
    TextResult textSeedStop();
    TextResult textInstall();
    void textStatus(char *out, size_t len) const;
    void verLine(char *out, size_t len) const; // the !ver line: the image this node holds
    static const char *helpText();
    LoraOtaModule();
    ~LoraOtaModule(); // out of line: Verify is incomplete here

  protected:
    ProcessMessage handleReceived(const meshtastic_MeshPacket &mp) override;
    int32_t runOnce() override;

  private:
    enum class Phase : uint8_t { Idle = 0, Receiving = 1, Verifying = 2, Ready = 3, Failed = 4, Installing = 5 };

    // Who ordered the relay (panel SeedTo or !seed text command) and what was reported to them.
    struct RelayCtl {
        NodeNum commander = 0;
        uint8_t commanderChannel = 0;
        uint8_t lastReportDecile = 0;
        NodeNum textTo = 0; // admin who started it with !seed: told the result as text
        uint8_t textKey[32] = {0};
    } relayCtl;

    // The staged image (flash-mapped) as the relay's source.
    class StagingSource final : public lora_ota::SeedSource
    {
      public:
        explicit StagingSource(const lora_ota::OtaStaging &st) : st_(st) {}
        const ota_common::Manifest &manifest() const override { return st_.manifest(); }
        const uint8_t *signature() const override { return st_.signature(); }
        bool read(uint32_t off, uint8_t *buf, size_t len) override;

      private:
        const lora_ota::OtaStaging &st_;
    };

    // SeederHost
    void seedSend(NodeNum to, uint8_t channel, const uint8_t *data, size_t len) override;
    void seedNeedKey(NodeNum to, uint8_t channel) override { requestKey(to, channel); }
    bool seedPushNodeInfo(NodeNum to, uint8_t channel) override;
    void seedProgress(bool force) override { relayReport(force); }
    void seedFinished(RelayState s) override;

    void send_frame(const uint8_t *data, size_t len) override;
    void sendTo(NodeNum to, uint8_t channel, const uint8_t *data, size_t len, bool zeroHop);
    void sendSimple(NodeNum to, uint8_t channel, uint8_t type, uint8_t session, uint16_t index, bool zeroHop);
    void startSession(const meshtastic_MeshPacket &mp, uint8_t session);
    void endSession();
    void afterFrame();
    void captureManifest(const ota_common::OtaFrameHeader &h, const uint8_t *p, size_t n);
    void sendStatus(NodeNum to, uint8_t channel, NodeNum via = 0, int8_t viaSnrQ = 0);
    void handleQuery(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n);
    void handleQueryNeighbors(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n);
    struct Verify;
    bool verifyStep();
    bool consumeOutput(Verify &v, const ota_common::Manifest &m, size_t n);
    void loadAdminKeys();
    bool isAdminCommand(const meshtastic_MeshPacket &mp) const;

    void handleSeedTo(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n);
    void handleActivate(const meshtastic_MeshPacket &mp, const uint8_t *p, size_t n);
    void relayReport(bool force);
    void sendSeedReport(NodeNum to, uint8_t channel, NodeNum target, RelayState state, uint8_t targetPhase, uint16_t acked,
                        uint16_t total, uint8_t reject, uint8_t session);
    bool relayActive() const;
    RelayState beginRelay(NodeNum target, uint8_t channel, uint8_t dutyPermille, bool fast = false, bool hide = false);
    void installNow(uint32_t rebootDelayMs);
    TextNotify textNotify = nullptr;
    void requestKey(NodeNum peer, uint8_t channel);
    lora_ota::KeyGuard rxKey, relayKey; // peer keys kept for the transfer, see OtaSeeder.h
    uint16_t keyRestores = 0;           // since boot, both sides
    uint16_t rxResumes = 0;             // since boot: a receive session resumed with blocks already in flash
    void noteHops(const meshtastic_MeshPacket &mp);
    int hopsTo(NodeNum peer) const;
    uint32_t requestWaitMs() const;
    void sendRequestNow(const uint8_t *data, size_t len);

    lora_ota::OtaStaging staging;
    ota_common::AdminKeyVerifier verifier;
    std::unique_ptr<ota_common::OtaReceiver> rx;
    Phase phase = Phase::Idle;
    uint8_t lastReject = 0;
    NodeNum seeder = 0;
    uint8_t seederChannel = 0;
    bool seederHidden = false; // it announced FEATURE_HIDDEN in its Start
    uint8_t sessionId = 0;
    uint32_t lastFrameMs = 0;
    uint32_t lastPollMs = 0;
    uint32_t frameGapMs = 2000;
    struct PendingStatus { // answer to a broadcast Query, delayed so neighbours don't all transmit at once
        NodeNum to = 0;
        uint8_t channel = 0;
        NodeNum via = 0;
        int8_t viaSnrQ = 0;
        uint32_t setMs = 0;
        uint32_t delayMs = 0;
    } pendingStatus;
    uint32_t lastNeighborQueryMs = 0;
    // Receiver-side pacing: the next Request goes out only when the seeder's frames we received plus our own
    // since the previous Request fit in rxDutyPermille of the time elapsed (the seeder just answers requests).
    uint16_t rxDutyPermille = 35;
    uint32_t reqFromMs = 0;
    uint32_t reqAirMs = 0;
    uint8_t pendingReq[32];
    size_t pendingReqLen = 0;
    uint8_t unansweredPolls = 0;
    struct PeerHops { // hops the last packet from a peer travelled: our replies to it use exactly that
        NodeNum node = 0;
        uint8_t hops = 0;
    } peerHops[8];
    uint8_t peerHopsNext = 0;
    NodeNum keyAsked = 0;
    uint32_t keyAskedMs = 0;
    uint8_t manifestBuf[256];
    uint16_t manifestFill = 0;

    std::unique_ptr<Verify> verify;
    StagingSource stagingSource{staging};
    lora_ota::Seeder relay{*this};
};

extern LoraOtaModule *loraOtaModule;

#endif

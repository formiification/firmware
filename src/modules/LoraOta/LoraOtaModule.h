#pragma once
#include "configuration.h"

#if defined(MESHTASTIC_LORA_OTA) && MESHTASTIC_LORA_OTA && defined(NRF52840_XXAA)

#include "OtaStaging.h"
#include "SinglePortModule.h"
#include "concurrency/OSThread.h"
#include "ota_common/admin_key_verifier.h"
#include "ota_common/merkle.h"
#include "ota_common/transport.h"
#include <memory>
#include <vector>

// Fork frame types on LORA_OTA_APP, after ota-common's 1..11.
enum class LoraOtaExtFrame : uint8_t {
    Query = 12,          // any -> node: reply with Status (optional body: reply-to node, le32)
    Status = 13,         // node -> asker
    Activate = 14,       // admin -> node: install the Ready staged image (payload: sha256 + XEdDSA signature)
    SeedTo = 15,         // admin (PKI) -> node: seed the staged image to a 0-hop neighbour
    SeedReport = 16,     // node -> admin: progress of that relay session
    QueryNeighbors = 17, // admin (PKI) -> node: broadcast a 0-hop Query whose Status goes to the reply-to node
};

enum class RelayState : uint8_t {
    Idle = 0,
    Starting = 1,
    Transferring = 2,
    Done = 3,
    Verified = 4,
    Failed = 5,
    Aborted = 6,
    Timeout = 7,
    Denied = 8,
    NoImage = 9,
    Cancelled = 10,
    Busy = 11,
};

class LoraOtaModule : public SinglePortModule, private concurrency::OSThread, private ota_common::IFrameOut
{
  public:
    /// Read-only view of the staged image, for status text (NodeListCmd !ver).
    const lora_ota::OtaStaging &stagingView() const { return staging; }

    // Text-command entry points (NodeListCmd !ota/!seed/!install). The caller has already checked that the
    // request is a PKI DM from an admin key; replies and the end-of-seed notice go back as PKI text.
    enum class TextResult : uint8_t { Ok, Busy, NoImage, NotReady, Installed, SameTarget, Idle };
    using TextNotify = void (*)(NodeNum to, const uint8_t *key, const char *text);
    void setTextNotify(TextNotify fn) { textNotify = fn; }
    TextResult textSeed(NodeNum target, NodeNum requester, const uint8_t *key);
    TextResult textSeedStop();
    TextResult textInstall();
    void textStatus(char *out, size_t len) const;
    LoraOtaModule();
    ~LoraOtaModule(); // out of line: Verify is incomplete here

  protected:
    ProcessMessage handleReceived(const meshtastic_MeshPacket &mp) override;
    int32_t runOnce() override;

  private:
    enum class Phase : uint8_t { Idle = 0, Receiving = 1, Verifying = 2, Ready = 3, Failed = 4, Installing = 5 };

    struct Relay {
        NodeNum target = 0;
        uint8_t channel = 0;
        uint8_t session = 0;
        NodeNum commander = 0;
        uint8_t commanderChannel = 0;
        RelayState state = RelayState::Idle;
        std::vector<ota_common::Hash256> leaves;
        std::vector<bool> acked;
        uint16_t ackedCount = 0;
        uint8_t targetPhase = 0xFF;
        uint8_t targetReject = 0;
        uint8_t lastReportDecile = 0;
        uint32_t startedMs = 0;
        uint32_t lastStartMs = 0;
        uint32_t lastRxMs = 0;
        uint32_t lastQueryMs = 0;
        uint32_t doneMs = 0;
        uint8_t dutyPermille = 0;     // asked of the target in Start
        uint8_t unansweredStarts = 0; // Starts sent since the target last answered
        uint16_t resumes = 0;         // the target went silent mid-transfer and answered a re-sent Start
        uint16_t nodeInfoPushes = 0;  // our NodeInfo sent to a silent target so it can decrypt us again
        NodeNum textTo = 0;           // admin who started it with !seed: told the result as text
        uint8_t textKey[32] = {0};
    };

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
    void relayFrame(const ota_common::OtaFrameHeader &h, const uint8_t *p, size_t n);
    void relaySendUnit(uint8_t type, uint16_t index, const uint8_t *data, size_t len);
    void relayTick();
    void relayFinish(RelayState s);
    void relayReport(bool force);
    void sendSeedReport(NodeNum to, uint8_t channel, NodeNum target, RelayState state, uint8_t targetPhase, uint16_t acked,
                        uint16_t total, uint8_t reject, uint8_t session);
    bool relayActive() const;
    RelayState beginRelay(NodeNum target, uint8_t channel, uint8_t dutyPermille);
    void installNow(uint32_t rebootDelayMs);
    TextNotify textNotify = nullptr;
    void requestKey(NodeNum peer, uint8_t channel);
    // A busy mesh churns the node database and can drop the public key of the peer we are transferring with;
    // PKI frames from it are then dropped before they reach us and the transfer deadlocks. Keep a copy of
    // the peer's key (taken from its own PKI frames) and put it back if the database loses it.
    struct KeyGuard {
        NodeNum node = 0;
        uint8_t key[32] = {0};
        bool have = false;
        uint32_t lastRestoreMs = 0;
    };
    void guardKey(KeyGuard &g, NodeNum node);
    void guardKeyFrom(KeyGuard &g, const meshtastic_MeshPacket &mp);
    void keepKey(KeyGuard &g);
    KeyGuard rxKey, relayKey;
    uint16_t keyRestores = 0; // since boot, both sides
    uint16_t rxResumes = 0;   // since boot: a receive session resumed with blocks already in flash
    void noteHops(const meshtastic_MeshPacket &mp);
    int hopsTo(NodeNum peer) const;
    static uint32_t frameAirMs(size_t len);
    uint32_t requestWaitMs() const;
    void sendRequestNow(const uint8_t *data, size_t len);

    lora_ota::OtaStaging staging;
    ota_common::AdminKeyVerifier verifier;
    std::unique_ptr<ota_common::OtaReceiver> rx;
    Phase phase = Phase::Idle;
    uint8_t lastReject = 0;
    NodeNum seeder = 0;
    uint8_t seederChannel = 0;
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
    Relay relay;
};

extern LoraOtaModule *loraOtaModule;

#endif

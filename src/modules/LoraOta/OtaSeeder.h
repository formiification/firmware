#pragma once
// Sender side of a LoRa OTA transfer to one 0-hop neighbour: Start, answers to the target's Requests (manifest,
// merkle proof + block), Acks, Done, re-kicks after silence. The target paces the transfer; the image comes from
// a SeedSource (the node's staged image in flash, or a package file on a hub).

#include "OtaProtocol.h"

#if defined(LORA_OTA_NODE) || defined(LORA_OTA_HUB)

#include "MeshTypes.h"
#include "ota_common/manifest.h"
#include "ota_common/merkle.h"
#include "ota_common/transport.h"
#include <vector>

namespace lora_ota
{

class SeedSource
{
  public:
    virtual ~SeedSource() = default;
    virtual const ota_common::Manifest &manifest() const = 0;
    virtual const uint8_t *signature() const = 0; // 64 bytes
    virtual bool read(uint32_t off, uint8_t *buf, size_t len) = 0;
};

class SeederHost
{
  public:
    virtual ~SeederHost() = default;
    virtual void seedSend(NodeNum to, uint8_t channel, const uint8_t *data, size_t len) = 0; // 0-hop DM
    virtual void seedNeedKey(NodeNum to, uint8_t channel) = 0;      // NodeInfo exchange if we lack its key
    virtual bool seedPushNodeInfo(NodeNum to, uint8_t channel) = 0; // our NodeInfo (no reply wanted), even if we know its key
    virtual void seedProgress(bool force) = 0;                      // acked count or state changed
    virtual void seedFinished(RelayState s) = 0;
};

// A peer's public key kept for the length of a transfer. A busy mesh churns the node database and can drop it;
// PKI frames from the peer are then dropped before they reach us and the transfer deadlocks. keep() puts it back.
struct KeyGuard {
    NodeNum node = 0;
    uint8_t key[32] = {0};
    bool have = false;
    uint32_t lastRestoreMs = 0;
    void reset(NodeNum n);                      // take the key from the node database
    void from(const meshtastic_MeshPacket &mp); // a decrypted PKI frame from the peer: the freshest copy
    bool keep();                                // true when the key had to be restored
};

class Seeder
{
  public:
    explicit Seeder(SeederHost &host) : host_(host) {}

    // Leaves are hashed here (reads every block once); false if the source cannot be read.
    // fast: push blocks at fastLimitPercent() instead of answering the target's paced Requests.
    bool begin(NodeNum target, uint8_t channel, uint8_t dutyPermille, SeedSource *src, bool fast = false, bool hide = false);
    bool active() const
    {
        return !over_ && (state == RelayState::Starting || state == RelayState::Transferring || state == RelayState::Done);
    }
    void frame(const ota_common::OtaFrameHeader &h, const uint8_t *p, size_t n);
    void tick();
    void finish(RelayState s); // also tells the host
    uint16_t total() const { return src_ ? src_->manifest().block_count : 0; }
    // Blocks the target holds: what it already had when we started (set by the caller) plus what it acked since.
    uint16_t progress() const
    {
        uint32_t p = (uint32_t)baseHave + ackedCount;
        return p > total() ? total() : (uint16_t)p;
    }
    const SeedSource *source() const { return src_; }
    uint32_t nextTickMs() const; // when the host should call tick() again

    NodeNum target = 0;
    uint8_t channel = 0;
    uint8_t session = 0;
    RelayState state = RelayState::Idle;
    uint16_t ackedCount = 0; // blocks the target gained since the start: from its Requests, Acks and Status
    uint16_t baseHave = 0; // blocks of this image the target already held (resumed transfer), 0 if unknown
    uint8_t targetPhase = 0xFF;
    uint8_t targetReject = 0;
    uint8_t dutyPermille = 0;     // asked of the target in Start
    uint8_t unansweredStarts = 0; // Starts sent since the target last answered
    uint16_t resumes = 0;         // the target went silent mid-transfer and answered a re-sent Start
    uint16_t nodeInfoPushes = 0;  // our NodeInfo sent to a silent target so it can decrypt us again
    uint32_t startedMs = 0;
    bool fast = false;
    bool hide = false;   // ordered hidden (FEATURE_HIDDEN)
    bool hidden = false; // and the target announced it takes such frames: the host flags ours
    uint8_t repeat = 1; // fast: copies of every fragment, adapted to the losses

  private:
    void setHeld(uint16_t have);
    // Fast mode: one unit (manifest, or proof + block) goes out fragment by fragment at our own pace, then we wait
    // for its Ack. The target's Status is the truth about what it holds; a Query asks for it when an Ack is missing.
    enum class FastStep : uint8_t { Send, WaitAck, WaitStatus };
    void fastTick();
    void fastFrame(const ota_common::OtaFrameHeader &h, const uint8_t *p, size_t n);
    void fastStatus(uint8_t session, const uint8_t *p, size_t n);
    void fastLoad(uint16_t index);
    void fastBlockResult(bool ok);
    void fastAdvance(uint16_t have);
    void fastQuery();
    void fastSendFragment();
    void fastSent(size_t len);
    void sendStart();
    void sendUnit(uint8_t type, uint16_t index, const uint8_t *data, size_t len);
    void sendSimple(uint8_t type, uint16_t index);

    SeederHost &host_;
    SeedSource *src_ = nullptr;
    std::vector<ota_common::Hash256> leaves_;
    bool over_ = true; // finish() ran: a relay can end as Done (sent, never heard verified), which is active until then
    std::vector<uint8_t> block_;
    uint32_t lastStartMs_ = 0;
    uint32_t lastRxMs_ = 0;
    uint32_t lastQueryMs_ = 0;
    uint32_t doneMs_ = 0;

    FastStep step_ = FastStep::Send;
    std::vector<uint8_t> first_; // manifest + signature, or the block's proof
    uint16_t unit_ = 0;          // kIndexManifest or the block being sent
    uint16_t blockLen_ = 0;      // bytes of block_ that follow first_ (0 for the manifest)
    uint16_t cursor_ = 0;        // next transmission within the unit, repeats included
    uint16_t have_ = 0;          // blocks the target holds, in order
    uint8_t blockFails_ = 0;     // failed attempts at the current block
    uint8_t queries_ = 0;        // Queries sent since the target last answered
    uint8_t tries_ = 0, triesOk_ = 0; // block attempts at the current repeat
    uint32_t nextTxMs_ = 0;
    uint32_t waitFromMs_ = 0;
    uint32_t waitMs_ = 0;
    uint32_t progressMs_ = 0;
};

float fastLimitPercent();
uint32_t frameAirMs(size_t len); // airtime of one of our frames, PKI and packet headers included

} // namespace lora_ota

#endif

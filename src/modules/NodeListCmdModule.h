#pragma once
#include "configuration.h"
#if !MESHTASTIC_EXCLUDE_NODELISTCMDS && !MESHTASTIC_EXCLUDE_PKI && !MESHTASTIC_EXCLUDE_TEXTMESSAGE
#include "SinglePortModule.h"
#include "concurrency/OSThread.h"

// PKI DM text commands from an admin key: list/add/remove favorites and ignored, list direct neighbours with
// their SNR, send our NodeInfo, report versions, !help.
// Everyone else is ignored silently; the text is always passed on to the other modules.
class NodeListCmdModule : public SinglePortModule, private concurrency::OSThread
{
  public:
    NodeListCmdModule();

  protected:
    bool wantPacket(const meshtastic_MeshPacket *p) override;
    ProcessMessage handleReceived(const meshtastic_MeshPacket &mp) override;
    int32_t runOnce() override;

  private:
    enum class ListKind : uint8_t { FAVORITES, IGNORED, DIRECTS };

    // One page goes out per runOnce() so a long list doesn't flood the channel.
    struct ListJob {
        bool active = false;
        NodeNum to = 0;
        uint8_t key[32] = {0};
        ListKind kind = ListKind::FAVORITES;
        uint16_t nextPage = 0;
        uint16_t lastPage = 0;
    } job;

    uint32_t lastListMs = 0;
    NodeNum lastListFrom = 0;

    static size_t countFor(ListKind kind);
    static uint16_t perPageFor(ListKind kind);
    static const char *labelFor(ListKind kind);
    void startList(const meshtastic_MeshPacket &mp, ListKind kind, const char *arg);
    void handleFlag(const meshtastic_MeshPacket &mp, ListKind kind, bool set, const char *arg);
    void handleNodeInfo(const meshtastic_MeshPacket &mp, const char *arg);
    void handleVersion(const meshtastic_MeshPacket &mp);
    void handleOta(const meshtastic_MeshPacket &mp, const char *cmd, const char *arg);
    void sendText(NodeNum to, const uint8_t *key, const char *text);
    static NodeListCmdModule *instance; // for the LoRaOTA end-of-seed notice
    static void otaNotify(NodeNum to, const uint8_t *key, const char *text);
};

#endif

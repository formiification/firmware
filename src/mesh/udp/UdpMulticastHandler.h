#pragma once
#if HAS_UDP_MULTICAST
#include "concurrency/OSThread.h"
#include "configuration.h"
#include "main.h"
#include "mesh/Router.h"
#include "mesh/udp/UdpPeers.h"
#include "mesh/udp/UdpRxQueue.h"

#if HAS_ETHERNET && defined(ARCH_NRF52)
#include "mesh/eth/ethClient.h"
#else
#include <WiFi.h>
#endif

#include <AsyncUDP.h>

#if HAS_ETHERNET && defined(ARCH_ESP32)
#include <ETH.h>
#if HAS_ETHERNET && defined(ETH_SHARED_SPI)
#include "platform/esp32/SharedBusEthernet.h"
#endif
#if HAS_ETHERNET && defined(USE_CH390D)
#include "ESP32_CH390.h"
#endif
#endif // HAS_ETHERNET

#define UDP_MULTICAST_DEFAUL_PORT 4403 // Default port for UDP multicast is same as TCP api server

// The receive callback runs on the UDP task (libuv's thread on meshtasticd, async_udp on ESP32), but the router's
// receive queue and the packet pool belong to the main loop. The callback only queues the datagram; runOnce() decodes it.
#ifdef ARCH_NRF52
static constexpr size_t UDP_RX_SLOTS = 4;
#else
static constexpr size_t UDP_RX_SLOTS = 8;
#endif
static constexpr int32_t UDP_RX_POLL_MS = 20;
#if HAS_UDP_UNICAST_PEERS
// fork: each queued datagram is followed by [unicast flag, source IPv4 x4] for the unicast peers path
static constexpr size_t UDP_RX_META = 5;
#else
static constexpr size_t UDP_RX_META = 0;
#endif

class UdpMulticastHandler final : private concurrency::OSThread
{
  public:
    UdpMulticastHandler() : concurrency::OSThread("UdpMulticast"), isRunning(false) { udpIpAddress = IPAddress(239, 0, 0, 69); }

    void start()
    {
        if (isRunning) {
            LOG_DEBUG("UDP multicast already running");
            return;
        }
        if (udp.listenMulticast(udpIpAddress, UDP_MULTICAST_DEFAUL_PORT, 64)) {
#if defined(ARCH_NRF52) || defined(ARCH_PORTDUINO)
            LOG_DEBUG("UDP Listening on IP: %u.%u.%u.%u:%u", udpIpAddress[0], udpIpAddress[1], udpIpAddress[2], udpIpAddress[3],
                      UDP_MULTICAST_DEFAUL_PORT);
#elif defined(USE_WS5500)
            LOG_DEBUG("UDP Listening on IP: %s", ETH.localIP().toString().c_str());
#elif defined(USE_CH390D)
            LOG_DEBUG("UDP Listening on IP: %s", CH390.localIP().toString().c_str());
#else
            LOG_DEBUG("UDP Listening on IP: %s", WiFi.localIP().toString().c_str());
#endif
            udp.onPacket([this](AsyncUDPPacket packet) { onReceive(packet); });
            isRunning = true;
        } else {
            LOG_DEBUG("Failed to listen on UDP");
        }
    }

    void stop()
    {
        if (!isRunning) {
            return;
        }
        LOG_DEBUG("Stopping UDP multicast");
#if defined(ARCH_ESP32) || defined(ARCH_NRF52)
        udp.close();
#endif
        isRunning = false;
    }

    // On the UDP task: hand the datagram to the main loop.
    void onReceive(AsyncUDPPacket &packet)
    {
        if (!isRunning) {
            return;
        }
        size_t packetLength = packet.length();
#if defined(ARCH_NRF52)
        IPAddress ip = packet.remoteIP();
        LOG_DEBUG("UDP broadcast from: %u.%u.%u.%u, len=%u", ip[0], ip[1], ip[2], ip[3], packetLength);
#elif !defined(ARCH_PORTDUINO)
        // FIXME(PORTDUINO): arduino lacks IPAddress::toString()
        LOG_DEBUG("UDP broadcast from: %s, len=%u", packet.remoteIP().toString().c_str(), packetLength);
#endif
#if HAS_UDP_UNICAST_PEERS
        if (packetLength > meshtastic_MeshPacket_size) {
            LOG_WARN("UDP datagram too long (len=%u), dropping", packetLength);
            return;
        }
        uint8_t buf[meshtastic_MeshPacket_size + UDP_RX_META];
        memcpy(buf, packet.data(), packetLength);
        IPAddress src = packet.remoteIP();
        buf[packetLength] = packet.isMulticast() ? 0 : 1;
        for (int i = 0; i < 4; i++)
            buf[packetLength + 1 + i] = src[i];
        if (!rxQueue.push(buf, packetLength + UDP_RX_META))
#else
        if (!rxQueue.push(packet.data(), packetLength))
#endif
            LOG_WARN("UDP receive queue full or datagram too long (len=%u), dropping", packetLength);
    }

    int32_t runOnce() override
    {
        static uint8_t datagram[meshtastic_MeshPacket_size + UDP_RX_META];
#if HAS_UDP_UNICAST_PEERS
        rxQueue.drain(datagram, [this](const uint8_t *data, size_t len) {
            if (len < UDP_RX_META)
                return;
            len -= UDP_RX_META;
            uint32_t srcAddr;
            memcpy(&srcAddr, data + len + 1, 4);
            handleDatagram(data, len, data[len] != 0, srcAddr);
        });
#else
        rxQueue.drain(datagram, [this](const uint8_t *data, size_t len) { handleDatagram(data, len); });
#endif
        return UDP_RX_POLL_MS; // anything left over waits for the next poll
    }

    // On the main loop: decode and hand to the router.
    void handleDatagram(const uint8_t *data, size_t packetLength, bool unicast = false, uint32_t srcAddr = 0)
    {
        if (!isRunning) {
            return;
        }
        meshtastic_MeshPacket mp = meshtastic_MeshPacket_init_zero;
        LOG_DEBUG("Decoding MeshPacket from UDP len=%u", packetLength);
        bool isPacketDecoded = pb_decode_from_bytes(data, packetLength, &meshtastic_MeshPacket_msg, &mp);
        if (isPacketDecoded && router && mp.which_payload_variant == meshtastic_MeshPacket_encrypted_tag) {
            // Drop packets with spoofed local origin - no legitimate LAN node should send from=0 or our own nodeNum
            if (isFromUs(&mp)) {
                LOG_WARN("UDP packet with spoofed local from=0x%08x, dropping", mp.from);
                return;
            }
            // Same clamp the MQTT ingress applies: an out-of-range hop count is not relayable.
            if (mp.hop_limit > HOP_MAX || mp.hop_start > HOP_MAX) {
                LOG_WARN("UDP packet with invalid hop_limit(%u) or hop_start(%u), dropping", mp.hop_limit, mp.hop_start);
                return;
            }
#if HAS_UDP_UNICAST_PEERS
            if (unicast) {
                if (!udppeers::isPrivate(srcAddr)) {
                    LOG_WARN("UDP unicast from non-RFC1918 %s, dropping", IPAddress(srcAddr).toString().c_str());
                    return;
                }
                udppeers::noteSource(mp.from, mp.id, srcAddr);
            }
#endif
            mp.transport_mechanism = meshtastic_MeshPacket_TransportMechanism_TRANSPORT_MULTICAST_UDP;
            // Authentication metadata is local-only; Router re-establishes it after successful PKI decryption.
            mp.pki_encrypted = false;
            mp.public_key.size = 0;
            // The LoRa header does not carry these, so a radio arrival has them at their defaults; a sent
            // MAX priority would outrank the ACK ceiling and evict one of ours from the TX queue.
            mp.tx_after = 0;
            mp.priority = meshtastic_MeshPacket_Priority_UNSET;
            UniquePacketPoolPacket p = packetPool.allocUniqueCopy(mp);
            if (!p)
                return;
            // Unset received SNR/RSSI - no local RF measurement exists for a UDP arrival. rx_rssi
            // has explicit presence, so also clear has_rx_rssi: `mp` may have arrived already
            // carrying a real measurement from whichever node forwarded it onto UDP, and leaving
            // the presence bit set would misrepresent that stale value as "0 dBm over UDP".
            p->rx_snr = 0;
            p->rx_rssi = 0;
            p->has_rx_rssi = false;
            router->enqueueReceivedMessage(p.release());
        }
    }

    bool onSend(const meshtastic_MeshPacket *mp)
    {
        if (!isRunning || !mp || !udp) {
            return false;
        }
#if defined(ARCH_NRF52)
        if (!isEthernetAvailable()) {
            return false;
        }
#elif defined(USE_WS5500)
        if (!ETH.connected()) {
            return false;
        }
#elif defined(USE_CH390D)
        if (!CH390.isConnected()) {
            return false;
        }
#elif !defined(ARCH_PORTDUINO)
        if (WiFi.status() != WL_CONNECTED) {
            return false;
        }
#endif
        if (mp->transport_mechanism == meshtastic_MeshPacket_TransportMechanism_TRANSPORT_MULTICAST_UDP) {
            LOG_ERROR("Attempt to send UDP sourced packet over UDP");
        }
        LOG_DEBUG("Broadcasting packet over UDP (id=%u)", mp->id);
        uint8_t buffer[meshtastic_MeshPacket_size];
        size_t encodedLength = pb_encode_to_bytes(buffer, sizeof(buffer), &meshtastic_MeshPacket_msg, mp);
        bool sent = udp.writeTo(buffer, encodedLength, udpIpAddress, UDP_MULTICAST_DEFAUL_PORT);
#if HAS_UDP_UNICAST_PEERS
        sendToPeers(mp, buffer, encodedLength);
#endif
        return sent;
    }

  private:
#if HAS_UDP_UNICAST_PEERS
    void sendToPeers(const meshtastic_MeshPacket *mp, const uint8_t *buffer, size_t len)
    {
        udppeers::PeerList peers;
        bool have = udppeers::get(peers);
        char why[96];
        udppeers::diag(why, sizeof(why));
        uint32_t sig = have ? peers.port : 0;
        for (uint8_t i = 0; i < peers.count; i++)
            sig = sig * 31 + peers.addr[i];
        for (const char *c = why; *c; c++)
            sig = sig * 31 + *c;
        if (sig != peersSig) {
            peersSig = sig;
            LOG_INFO("UDP unicast peers (port %u): %u (%s)", peers.port, peers.count, why);
            for (uint8_t i = 0; i < peers.count; i++)
                LOG_INFO("  peer %s", IPAddress(peers.addr[i]).toString().c_str());
        }
        uint32_t skip = udppeers::sourceOf(mp->from, mp->id);
        for (uint8_t i = 0; i < peers.count; i++) {
            if (peers.addr[i] == skip)
                continue;
            if (!udp.writeTo(buffer, len, IPAddress(peers.addr[i]), peers.port))
                LOG_WARN("UDP unicast to %s failed", IPAddress(peers.addr[i]).toString().c_str());
        }
    }
    uint32_t peersSig = 0;
#endif
    IPAddress udpIpAddress;
    AsyncUDP udp;
    bool isRunning;
    UdpRxQueue<UDP_RX_SLOTS, meshtastic_MeshPacket_size + UDP_RX_META> rxQueue;
};
#endif // HAS_UDP_MULTICAST

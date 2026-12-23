#pragma once
// LoRa OTA pieces shared by the node module (nRF52840, stages and installs images) and the hub module (ESP32,
// stores signed packages for other boards and seeds them to neighbours).

#include "configuration.h"

#if defined(MESHTASTIC_LORA_OTA) && MESHTASTIC_LORA_OTA && defined(NRF52840_XXAA)
#define LORA_OTA_NODE 1
#endif
#if defined(MESHTASTIC_LORA_OTA_HUB) && MESHTASTIC_LORA_OTA_HUB && defined(ARCH_ESP32)
#define LORA_OTA_HUB 1
#endif

#if defined(LORA_OTA_NODE) || defined(LORA_OTA_HUB)

#include <stddef.h>
#include <stdint.h>

// Fork frame types on LORA_OTA_APP, after ota-common's 1..11.
enum class LoraOtaExtFrame : uint8_t {
    Query = 12,          // any -> node: reply with Status (optional body: reply-to node, le32)
    Status = 13,         // node -> asker
    Activate = 14,       // admin -> node: install the Ready staged image (payload: sha256 + XEdDSA signature)
    SeedTo = 15,         // admin (PKI) -> node: seed the staged image to a 0-hop neighbour
    SeedReport = 16,     // node -> admin: progress of that relay session
    QueryNeighbors = 17, // admin (PKI) -> node: broadcast a 0-hop Query whose Status goes to the reply-to node
};

// Everything but the image itself (ota-common's Manifest 2, Block 3, Proof 4) is a short question or answer. At default
// priority a busy router sends those only after all the traffic it relays, minutes late.
constexpr bool loraOtaBulkFrame(uint8_t type)
{
    return type >= 2 && type <= 4;
}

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

namespace lora_ota
{
// Share of airtime a transfer may take, set by the seeder in Start (byte 12, permille) and enforced by the
// receiver; capped under the firmware's polite limit (half the EU868 duty cycle) so a relay never stalls on it.
constexpr uint8_t RELAY_DUTY_PERMILLE = 35;     // node-to-node seed ordered by the panel (SeedTo)
constexpr uint8_t TEXT_SEED_DUTY_PERMILLE = 20; // node-to-node seed started by the !seed text command: always 2 %
// "!seed ID fast": the sender pushes blocks without waiting for the target's paced Requests. It holds itself to 90 %
// of the region's hourly duty cycle (9 % in EU868; the rest stays free for our replies), or to 40 % when
// override_duty_cycle is set or the region has no limit.
constexpr float FAST_DUTY_OF_LIMIT = 0.9f;
constexpr float FAST_MAX_PERCENT = 40.0f;
constexpr uint8_t SLOW_SEED_DUTY_PERMILLE = 5; // "!seed ID slow": the lowest pace a receiver accepts
// Of a !seed text command, the hub's page, or a panel's SeedTo (byte 5, low 4 bits; absent or unknown = Normal, older
// nodes ignore it). SEED_HIDDEN in the same byte asks for a hidden transfer.
enum class SeedSpeed : uint8_t { Normal = 0, Fast = 1, Slow = 2 };
constexpr uint8_t SEED_HIDDEN = 0x10;
constexpr SeedSpeed seedSpeedFrom(uint8_t v)
{
    return (v & 0x0F) <= static_cast<uint8_t>(SeedSpeed::Slow) ? static_cast<SeedSpeed>(v & 0x0F) : SeedSpeed::Normal;
}
constexpr uint8_t seedDutyPermille(SeedSpeed s)
{
    return s == SeedSpeed::Slow ? SLOW_SEED_DUTY_PERMILLE : TEXT_SEED_DUTY_PERMILLE;
}
constexpr uint8_t relayDutyPermille(SeedSpeed s) // the same for a panel's SeedTo
{
    return s == SeedSpeed::Slow ? SLOW_SEED_DUTY_PERMILLE : RELAY_DUTY_PERMILLE;
}

// Status frame body (after the frame header). Version 2; fields appended later keep the version: readers
// check the length.
constexpr uint8_t STATUS_VERSION = 2;
constexpr size_t STATUS_LEN = 126;
constexpr size_t STATUS_FEATURES = 125; // bit field, absent (0) on builds before 2026-12-23
constexpr uint8_t FEATURE_SEED_SPEED = 0x01; // SeedTo may carry a SeedSpeed after the channel
// The node takes our 0-hop frames with the header's via_mqtt flag set, even with ignore_mqtt on (Router.cpp). MQTT gateways
// never publish a frame with that flag, so a transfer between two such nodes stays off the public brokers. It is used only
// when the seed was ordered "hidden", and by each side only once the other has announced this: the sender in Start (byte
// 13, absent or 0 for an ordinary seed), the receiver in the header field `total` of its
// Requests, Acks and Done, which older builds send as 0 and ignore.
constexpr uint8_t FEATURE_HIDDEN = 0x02;
constexpr size_t START_FEATURES = 13;

const char *relayStateName(RelayState s);

inline void putLe16(uint8_t *p, uint16_t v)
{
    p[0] = v;
    p[1] = v >> 8;
}
inline void putLe32(uint8_t *p, uint32_t v)
{
    for (int i = 0; i < 4; i++)
        p[i] = v >> (8 * i);
}
inline uint32_t getLe32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}
} // namespace lora_ota

#endif

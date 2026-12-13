#pragma once
// Signed LoRa OTA packages kept by a hub in LittleFS (/ota/<seq>_<sha8>.pkg, the package exactly as built:
// header + manifest + signature + payload). A package is admitted only if its signature verifies against one of
// this node's admin keys and its payload matches the manifest's merkle root. When space runs out the oldest
// packages go first (the one being seeded is kept).

#include "OtaProtocol.h"

#if defined(LORA_OTA_HUB)

#include "OtaSeeder.h"
#include "ota_common/admin_key_verifier.h"
#include "ota_common/manifest.h"
#include <string>
#include <vector>

namespace lora_ota
{

struct StoredPackage {
    uint32_t seq = 0; // admission order: higher is newer
    std::string path;
    ota_common::Manifest manifest{};
    uint8_t signature[64] = {0};
    uint32_t fileSize = 0;
    std::string sha8() const; // first 8 hex digits of the output sha256, as nodes report it
};

class OtaPackageStore
{
  public:
    static constexpr const char *DIR = "/ota";
    static constexpr uint32_t PAYLOAD_OFFSET = 16 + sizeof(ota_common::Manifest) + 64;
    static constexpr uint32_t MAX_PACKAGE = 960 * 1024;    // an nRF52840 application area, compressed or not
    static constexpr uint32_t FS_RESERVE = 96 * 1024;      // left free for the node database and config
    static constexpr uint32_t MIN_HEADER = PAYLOAD_OFFSET; // bytes needed to know what a package is

    void load();
    const std::vector<StoredPackage> &packages() const { return pkgs_; }
    const StoredPackage *find(uint32_t seq) const;
    uint32_t freeBytes() const;

    // Upload: begin() makes room (deleting the oldest packages except `keep`), write() streams the bytes,
    // commit() verifies and admits. abort() discards. Errors come back as short text for the HTTP reply.
    bool begin(uint32_t length, uint32_t keepSeq, std::string &err);
    bool write(const uint8_t *data, size_t len);
    bool commit(const ota_common::AdminKeyVerifier &verifier, const StoredPackage *&out, bool &duplicate, std::string &err);
    void abort();

    bool remove(uint32_t seq);

  private:
    static bool readHeader(const char *path, StoredPackage &p, uint32_t &size);
    void sort();

    std::vector<StoredPackage> pkgs_;
    uint32_t nextSeq_ = 1;
    bool uploading_ = false;
    uint32_t expected_ = 0, written_ = 0;
};

// A stored package as the seeder's source (reads blocks from the file).
class PackageFileSource final : public SeedSource
{
  public:
    void set(const StoredPackage &p) { pkg_ = p; }
    const StoredPackage &package() const { return pkg_; }
    const ota_common::Manifest &manifest() const override { return pkg_.manifest; }
    const uint8_t *signature() const override { return pkg_.signature; }
    bool read(uint32_t off, uint8_t *buf, size_t len) override;

  private:
    StoredPackage pkg_;
};

} // namespace lora_ota

#endif

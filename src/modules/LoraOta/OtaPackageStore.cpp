#include "OtaPackageStore.h"

#if defined(LORA_OTA_HUB)

#include "FSCommon.h"
#include "SPILock.h"
#include "concurrency/LockGuard.h"
#include "configuration.h"
#include "ota_common/merkle.h"
#include <algorithm>
#include <cstring>

namespace lora_ota
{
namespace
{
const char TMP_PATH[] = "/ota/upload.tmp";
File uploadFile;

bool fsRead(File &f, uint32_t off, uint8_t *buf, size_t len)
{
    return f.seek(off) && f.read(buf, len) == len;
}

// ota-common's XEdDSA verify (tweetnacl) needs more stack than the loop task has left deep inside an HTTP
// handler (the hub rebooted on it), so it runs in a short-lived task of its own and we wait for the answer.
struct VerifyJob {
    const ota_common::AdminKeyVerifier *verifier;
    const ota_common::Manifest *manifest;
    const uint8_t *sig;
    volatile bool done = false;
    volatile bool ok = false;
};

void verifyTask(void *arg)
{
    VerifyJob *j = static_cast<VerifyJob *>(arg);
    j->ok = j->verifier->verify(reinterpret_cast<const uint8_t *>(j->manifest), sizeof(*j->manifest), j->sig, 64);
    j->done = true;
    vTaskDelete(nullptr);
}

bool verifySignature(const ota_common::AdminKeyVerifier &v, const ota_common::Manifest &m, const uint8_t *sig)
{
    VerifyJob job{&v, &m, sig};
    if (xTaskCreate(verifyTask, "otaverify", 16384, &job, 1, nullptr) != pdPASS)
        return false;
    for (uint32_t start = millis(); !job.done && millis() - start < 20000;)
        delay(5);
    return job.done && job.ok;
}
} // namespace

std::string StoredPackage::sha8() const
{
    char s[9];
    snprintf(s, sizeof(s), "%02x%02x%02x%02x", manifest.output_sha256[0], manifest.output_sha256[1], manifest.output_sha256[2],
             manifest.output_sha256[3]);
    return s;
}

bool OtaPackageStore::readHeader(const char *path, StoredPackage &p, uint32_t &size)
{
    File f = FSCom.open(path, FILE_O_READ);
    if (!f)
        return false;
    size = f.size();
    uint8_t hdr[16];
    bool ok = size >= MIN_HEADER && fsRead(f, 0, hdr, sizeof(hdr)) && getLe32(hdr) == 0x41544F4Du /* "MOTA" */ &&
              (hdr[4] | hdr[5] << 8) == 1 && getLe32(hdr + 8) == sizeof(ota_common::Manifest) && getLe32(hdr + 12) == 64 &&
              fsRead(f, 16, reinterpret_cast<uint8_t *>(&p.manifest), sizeof(p.manifest)) &&
              fsRead(f, 16 + sizeof(p.manifest), p.signature, sizeof(p.signature));
    f.close();
    const ota_common::Manifest &m = p.manifest;
    return ok && m.magic == ota_common::kManifestMagic && m.block_size > 0 && m.block_size <= 4096 &&
           m.payload_length == size - PAYLOAD_OFFSET && m.block_count == (m.payload_length + m.block_size - 1) / m.block_size;
}

void OtaPackageStore::sort()
{
    std::sort(pkgs_.begin(), pkgs_.end(), [](const StoredPackage &a, const StoredPackage &b) { return a.seq > b.seq; });
}

void OtaPackageStore::load()
{
    concurrency::LockGuard g(spiLock);
    pkgs_.clear();
    FSCom.mkdir(DIR);
    FSCom.remove(TMP_PATH); // an upload cut by a reboot
    File dir = FSCom.open(DIR, FILE_O_READ);
    if (!dir)
        return;
    std::vector<std::string> bad;
    for (File f = dir.openNextFile(); f; f = dir.openNextFile()) {
        std::string name = f.name();
        size_t slash = name.rfind('/');
        if (slash != std::string::npos)
            name = name.substr(slash + 1);
        f.close();
        unsigned seq = 0;
        if (sscanf(name.c_str(), "%u_", &seq) != 1 || name.size() < 5 || name.compare(name.size() - 4, 4, ".pkg"))
            continue;
        StoredPackage p;
        p.seq = seq;
        p.path = std::string(DIR) + "/" + name;
        if (!readHeader(p.path.c_str(), p, p.fileSize)) {
            bad.push_back(p.path);
            continue;
        }
        nextSeq_ = std::max<uint32_t>(nextSeq_, seq + 1);
        pkgs_.push_back(p);
    }
    dir.close();
    for (const auto &b : bad) {
        LOG_WARN("LoRa OTA hub: dropping unreadable package %s", b.c_str());
        FSCom.remove(b.c_str());
    }
    sort();
    LOG_INFO("LoRa OTA hub: %u packages, %u KB free", (unsigned)pkgs_.size(), (unsigned)(freeBytes() / 1024));
}

uint32_t OtaPackageStore::freeBytes() const
{
    size_t total = FSCom.totalBytes(), used = FSCom.usedBytes();
    return used < total ? total - used : 0;
}

const StoredPackage *OtaPackageStore::find(uint32_t seq) const
{
    for (const auto &p : pkgs_)
        if (p.seq == seq)
            return &p;
    return nullptr;
}

bool OtaPackageStore::remove(uint32_t seq)
{
    concurrency::LockGuard g(spiLock);
    for (auto it = pkgs_.begin(); it != pkgs_.end(); ++it) {
        if (it->seq == seq) {
            FSCom.remove(it->path.c_str());
            LOG_INFO("LoRa OTA hub: removed package %s", it->path.c_str());
            pkgs_.erase(it);
            return true;
        }
    }
    return false;
}

bool OtaPackageStore::begin(uint32_t length, uint32_t keepSeq, std::string &err)
{
    abort();
    if (length < MIN_HEADER || length > MAX_PACKAGE) {
        err = "package size out of range";
        return false;
    }
    // Oldest first, never the one a transfer is reading.
    while (freeBytes() < length + FS_RESERVE) {
        const StoredPackage *oldest = nullptr;
        for (const auto &p : pkgs_)
            if (p.seq != keepSeq && (!oldest || p.seq < oldest->seq))
                oldest = &p;
        if (!oldest) {
            err = "no room in the filesystem";
            return false;
        }
        LOG_INFO("LoRa OTA hub: making room, deleting %s", oldest->path.c_str());
        remove(oldest->seq);
    }
    concurrency::LockGuard g(spiLock);
    uploadFile = FSCom.open(TMP_PATH, FILE_O_WRITE);
    if (!uploadFile) {
        err = "cannot create the upload file";
        return false;
    }
    uploading_ = true;
    expected_ = length;
    written_ = 0;
    return true;
}

bool OtaPackageStore::write(const uint8_t *data, size_t len)
{
    if (!uploading_ || written_ + len > expected_)
        return false;
    concurrency::LockGuard g(spiLock);
    if (uploadFile.write(data, len) != len)
        return false;
    written_ += len;
    return true;
}

void OtaPackageStore::abort()
{
    if (!uploading_)
        return;
    concurrency::LockGuard g(spiLock);
    uploadFile.close();
    FSCom.remove(TMP_PATH);
    uploading_ = false;
}

bool OtaPackageStore::commit(const ota_common::AdminKeyVerifier &verifier, const StoredPackage *&out, bool &duplicate,
                             std::string &err)
{
    out = nullptr;
    duplicate = false;
    if (!uploading_) {
        err = "no upload in progress";
        return false;
    }
    {
        concurrency::LockGuard g(spiLock);
        uploadFile.close();
    }
    uploading_ = false;
    StoredPackage p;
    uint32_t size = 0;
    bool ok;
    {
        concurrency::LockGuard g(spiLock);
        ok = written_ == expected_ && readHeader(TMP_PATH, p, size);
    }
    if (!ok) {
        err = "not a LoRa OTA package (header, manifest or length)";
    } else if (!verifySignature(verifier, p.manifest, p.signature)) {
        err = "signature does not verify against this node's admin keys";
        ok = false;
    } else {
        // The payload must be exactly what the manifest commits to.
        std::vector<ota_common::Hash256> leaves;
        leaves.reserve(p.manifest.block_count);
        std::vector<uint8_t> blk(p.manifest.block_size);
        concurrency::LockGuard g(spiLock);
        File f = FSCom.open(TMP_PATH, FILE_O_READ);
        for (uint32_t off = 0; ok && off < p.manifest.payload_length; off += p.manifest.block_size) {
            uint32_t n = std::min<uint32_t>(p.manifest.block_size, p.manifest.payload_length - off);
            ok = f && fsRead(f, PAYLOAD_OFFSET + off, blk.data(), n);
            if (ok)
                leaves.push_back(ota_common::hash_leaf(blk.data(), n));
        }
        f.close();
        if (ok && memcmp(ota_common::merkle_root(leaves).bytes, p.manifest.payload_merkle_root, 32) != 0)
            ok = false;
        if (!ok)
            err = "payload does not match the manifest's merkle root";
    }
    if (!ok) {
        concurrency::LockGuard g(spiLock);
        FSCom.remove(TMP_PATH);
        return false;
    }
    for (const auto &q : pkgs_) {
        if (!memcmp(q.manifest.output_sha256, p.manifest.output_sha256, 32) && !strncmp(q.manifest.env, p.manifest.env, 32)) {
            concurrency::LockGuard g(spiLock);
            FSCom.remove(TMP_PATH);
            out = &q;
            duplicate = true;
            return true;
        }
    }
    p.seq = nextSeq_++;
    p.fileSize = size;
    char name[48];
    snprintf(name, sizeof(name), "%s/%06u_%s.pkg", DIR, (unsigned)p.seq, p.sha8().c_str());
    p.path = name;
    {
        concurrency::LockGuard g(spiLock);
        if (!FSCom.rename(TMP_PATH, name)) {
            FSCom.remove(TMP_PATH);
            err = "cannot store the package";
            return false;
        }
    }
    pkgs_.push_back(p);
    sort();
    out = find(p.seq);
    LOG_INFO("LoRa OTA hub: stored %.*s %.*s as %s", 32, p.manifest.env, 48, p.manifest.base_version, name);
    return true;
}

bool PackageFileSource::read(uint32_t off, uint8_t *buf, size_t len)
{
    if (off + len > pkg_.manifest.payload_length)
        return false;
    concurrency::LockGuard g(spiLock);
    File f = FSCom.open(pkg_.path.c_str(), FILE_O_READ);
    if (!f)
        return false;
    bool ok = fsRead(f, OtaPackageStore::PAYLOAD_OFFSET + off, buf, len);
    f.close();
    return ok;
}

} // namespace lora_ota

#endif

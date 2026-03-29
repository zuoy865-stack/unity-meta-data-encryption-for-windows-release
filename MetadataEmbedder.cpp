// MetadataEmbedder.cpp
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include <algorithm>
#include <random>

#if defined(_M_X64) || defined(__SSE2__)
#include <emmintrin.h>
#endif

#pragma pack(push, 1)
struct EmbeddedMetadataFooterV2
{
    uint64_t magic;
    uint32_t version;
    uint32_t flags;
    uint64_t metadataOffset;
    uint64_t metadataSize;
    uint64_t manifestOffset;
    uint64_t manifestSize;
    uint64_t buildSalt;
    uint32_t headerCrc;
    uint32_t metadataCrc;
};

struct EncryptedManifestHeader
{
    uint32_t chunkCount;
    uint32_t entryState;
    uint32_t manifestFlags;
    uint32_t reserved;
};

struct EncryptedChunkDescriptor
{
    uint32_t offset;
    uint32_t size;
    uint32_t opSeed;
    uint8_t  opType;
    uint8_t  roundCount;
    uint8_t  tailMode;
    uint8_t  nextRule;
    uint32_t tailValue;
};
#pragma pack(pop)

static const uint64_t kEmbeddedMetadataMagicV2 = 0xD14C2A11B16F00DULL ^ 0x6A09E667F3BCC909ULL;
static const uint32_t kEmbeddedMetadataVersionV2 = 2;

static std::vector<uint8_t> ReadAllBytes(const std::string& path)
{
    std::ifstream f(path, std::ios::binary);
    if (!f)
        throw std::runtime_error("Failed to open file for reading: " + path);

    f.seekg(0, std::ios::end);
    std::streamoff size = f.tellg();
    f.seekg(0, std::ios::beg);

    if (size < 0)
        throw std::runtime_error("Invalid file size: " + path);

    std::vector<uint8_t> data(static_cast<size_t>(size));
    if (size > 0 && !f.read(reinterpret_cast<char*>(data.data()), size))
        throw std::runtime_error("Failed to read file: " + path);

    return data;
}

static void WriteAllBytes(const std::string& path, const std::vector<uint8_t>& data)
{
    std::ofstream f(path, std::ios::binary);
    if (!f)
        throw std::runtime_error("Failed to open file for writing: " + path);

    if (!data.empty())
        f.write(reinterpret_cast<const char*>(data.data()), (std::streamsize)data.size());

    if (!f)
        throw std::runtime_error("Failed to write file: " + path);
}

static inline uint32_t ReadU32LE(const uint8_t* p)
{
    uint32_t v;
    std::memcpy(&v, p, sizeof(v));
    return v;
}

static inline void WriteU32LE(uint8_t* p, uint32_t v)
{
    std::memcpy(p, &v, sizeof(v));
}

static inline uint64_t Rotl64(uint64_t x, int r)
{
    return (x << r) | (x >> (64 - r));
}

static inline uint64_t Mix64(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xBF58476D1CE4E5B9ULL;
    x ^= x >> 27;
    x *= 0x94D049BB133111EBULL;
    x ^= x >> 31;
    return x;
}

struct RoundKey128
{
    uint8_t bytes[16];
};

static RoundKey128 DeriveRoundKey(
    uint64_t buildSalt,
    uint32_t metadataSize,
    uint32_t chunkIndex,
    const EncryptedChunkDescriptor& desc,
    uint64_t imageStamp,
    uint64_t imageSize)
{
    uint64_t s0 = buildSalt ^ ((uint64_t)metadataSize << 32) ^ chunkIndex;
    uint64_t s1 = ((uint64_t)desc.offset << 32) | desc.size;
    uint64_t s2 = ((uint64_t)desc.opSeed << 16) ^ desc.tailValue ^ imageStamp;
    uint64_t s3 = imageSize
        ^ ((uint64_t)desc.opType << 56)
        ^ ((uint64_t)desc.roundCount << 48)
        ^ ((uint64_t)desc.tailMode << 40)
        ^ ((uint64_t)desc.nextRule << 32);

    s0 = Mix64(s0 ^ Rotl64(s2, 13));
    s1 = Mix64(s1 ^ Rotl64(s3, 29));
    s2 = Mix64(s2 ^ Rotl64(s0, 17));
    s3 = Mix64(s3 ^ Rotl64(s1, 41));

    RoundKey128 out{};
    std::memcpy(out.bytes + 0, &s0, 8);
    std::memcpy(out.bytes + 8, &s1, 8);

    for (int i = 0; i < 16; ++i)
    {
        uint8_t a = (uint8_t)(s2 >> ((i & 7) * 8));
        uint8_t b = (uint8_t)(s3 >> (((15 - i) & 7) * 8));
        out.bytes[i] ^= (uint8_t)(a + (b ^ (uint8_t)(i * 17 + 31)));
    }

    return out;
}

static uint32_t Crc32(const uint8_t* data, size_t size)
{
    static uint32_t table[256];
    static bool inited = false;

    if (!inited)
    {
        for (uint32_t i = 0; i < 256; ++i)
        {
            uint32_t c = i;
            for (int j = 0; j < 8; ++j)
                c = (c & 1) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            table[i] = c;
        }
        inited = true;
    }

    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < size; ++i)
        crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);

    return crc ^ 0xFFFFFFFFu;
}

static void ObfuscateManifest(uint8_t* manifest, uint32_t manifestSize, uint64_t buildSalt)
{
    for (uint32_t i = 0; i < manifestSize; ++i)
    {
        uint8_t s = (uint8_t)(buildSalt >> ((i & 7) * 8));
        uint8_t m = (uint8_t)(0x5D + i * 17);
        manifest[i] ^= (uint8_t)(s + m);
    }
}

static void ApplyRoundOp_Encrypt(uint8_t* data, uint32_t size, const RoundKey128& key, uint8_t opType, uint32_t seed)
{
    if (!data || size == 0)
        return;

#if defined(_M_X64) || defined(__SSE2__)
    __m128i key128 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(key.bytes));
#endif

    switch (opType % 3)
    {
    case 0: // xor128
    {
        uint32_t i = 0;
#if defined(_M_X64) || defined(__SSE2__)
        for (; i + 16 <= size; i += 16)
        {
            __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(data + i));
            v = _mm_xor_si128(v, key128);
            _mm_storeu_si128(reinterpret_cast<__m128i*>(data + i), v);
        }
#endif
        for (; i < size; ++i)
            data[i] ^= key.bytes[(i + seed) & 0x0F];
        break;
    }

    case 1: // encrypt = (x ^ k) rol r
    {
        for (uint32_t i = 0; i < size; ++i)
        {
            uint8_t k = key.bytes[(i ^ seed) & 0x0F];
            uint8_t r = (uint8_t)((seed + i) & 7);
            uint8_t v = (uint8_t)(data[i] ^ k);
            data[i] = (uint8_t)((v << r) | (v >> (8 - r)));
        }
        break;
    }

    case 2: // symmetric
    {
        uint32_t i = 0;
        for (; i + 4 <= size; i += 4)
        {
            uint32_t v = ReadU32LE(data + i);
            uint32_t m = ReadU32LE(key.bytes + (((i >> 2) & 1) * 4));
            v ^= (m + seed + i * 0x9E37u);
            WriteU32LE(data + i, v);
        }
        for (; i < size; ++i)
            data[i] ^= key.bytes[(seed + i * 3) & 0x0F];
        break;
    }
    }
}

static void ApplyTailFixup(uint8_t* p, uint32_t size, uint8_t tailMode, uint32_t tailValue)
{
    if (!p || size == 0)
        return;

    switch (tailMode % 3)
    {
    case 1:
        if (size >= 4)
        {
            uint32_t v = ReadU32LE(p + size - 4);
            v ^= tailValue;
            WriteU32LE(p + size - 4, v);
        }
        break;

    case 2:
        if (size >= 2)
        {
            uint16_t t16;
            std::memcpy(&t16, p + size - 2, sizeof(t16));
            t16 ^= (uint16_t)(tailValue & 0xFFFF);
            std::memcpy(p + size - 2, &t16, sizeof(t16));
        }
        p[size - 1] ^= (uint8_t)(tailValue >> 24);
        break;

    default:
        break;
    }
}

static uint64_t XorShift64(uint64_t& s)
{
    s ^= s >> 12;
    s ^= s << 25;
    s ^= s >> 27;
    return s * 0x2545F4914F6CDD1DULL;
}

static std::vector<EncryptedChunkDescriptor> BuildRandomizedChunks(uint32_t totalSize, uint64_t buildSalt)
{
    std::vector<EncryptedChunkDescriptor> chunks;
    uint64_t rng = buildSalt ^ 0x9E3779B97F4A7C15ULL;

    uint32_t offset = 0;
    while (offset < totalSize)
    {
        uint32_t remain = totalSize - offset;
        uint32_t size = 0x400 + (uint32_t)(XorShift64(rng) % 0x2800);
        if (size > remain)
            size = remain;

        EncryptedChunkDescriptor d{};
        d.offset = offset;
        d.size = size;
        d.opSeed = (uint32_t)XorShift64(rng);
        d.opType = (uint8_t)(XorShift64(rng) % 3);
        d.roundCount = (uint8_t)(2 + (XorShift64(rng) % 4)); // 2..5
        d.tailMode = (uint8_t)(XorShift64(rng) % 3);
        d.nextRule = (uint8_t)(XorShift64(rng) % 4);
        d.tailValue = (uint32_t)XorShift64(rng);

        chunks.push_back(d);
        offset += size;
    }

    // 打乱执行顺序
    for (size_t i = 0; i + 1 < chunks.size(); ++i)
    {
        size_t j = i + (size_t)(XorShift64(rng) % (chunks.size() - i));
        std::swap(chunks[i], chunks[j]);
    }

    return chunks;
}

static bool RunChunkStateMachineEncrypt(
    uint8_t* metadata,
    uint32_t metadataSize,
    const EncryptedChunkDescriptor* chunks,
    uint32_t chunkCount,
    uint32_t entryState,
    uint64_t buildSalt,
    uint64_t imageStamp,
    uint64_t imageSize)
{
    if (!metadata || !chunks || chunkCount == 0)
        return false;

    std::vector<uint8_t> visited(chunkCount, 0);
    uint32_t state = entryState % chunkCount;
    uint32_t done = 0;

    while (done < chunkCount)
    {
        if (state >= chunkCount)
            return false;

        if (visited[state])
        {
            uint32_t next = chunkCount;
            for (uint32_t i = 0; i < chunkCount; ++i)
            {
                if (!visited[i])
                {
                    next = i;
                    break;
                }
            }
            if (next == chunkCount)
                break;
            state = next;
        }

        const EncryptedChunkDescriptor& d = chunks[state];
        if (d.offset >= metadataSize || d.offset + d.size > metadataSize)
            return false;

        uint8_t* chunkPtr = metadata + d.offset;

        // 注意：加密端这里先 tail，再 round 正向
        // loader 端是 round 逆序，再 tail
        // 这样整体互逆
        ApplyTailFixup(chunkPtr, d.size, d.tailMode, d.tailValue);

        for (uint8_t round = 0; round < d.roundCount; ++round)
        {
            RoundKey128 rk = DeriveRoundKey(
                buildSalt ^ (uint64_t)round,
                metadataSize,
                state,
                d,
                imageStamp,
                imageSize);

            ApplyRoundOp_Encrypt(
                chunkPtr,
                d.size,
                rk,
                (uint8_t)((d.opType + round) % 3),
                d.opSeed ^ (uint32_t)(round * 0x45D9F3Bu));
        }

        visited[state] = 1;
        ++done;

        uint8_t pivot = chunkPtr[d.size ? (d.size - 1) : 0];

        switch (d.nextRule & 3)
        {
        case 0:
            state = (state + 1) % chunkCount;
            break;
        case 1:
            state = (state + pivot + 1) % chunkCount;
            break;
        case 2:
            state = ((uint32_t)d.opSeed ^ pivot) % chunkCount;
            break;
        default:
            state = (state + d.size + (pivot << 1)) % chunkCount;
            break;
        }
    }

    return true;
}

static uint64_t MakeBuildSalt()
{
    std::random_device rd;
    std::mt19937_64 gen(((uint64_t)rd() << 32) ^ rd());
    std::uniform_int_distribution<uint64_t> dist;
    return dist(gen);
}

static bool ReadPeInfo(const std::vector<uint8_t>& image, uint64_t& outStamp, uint64_t& outImageSize)
{
    outStamp = 0;
    outImageSize = 0;

    if (image.size() < 0x100)
        return false;

    if (image[0] != 'M' || image[1] != 'Z')
        return false;

    uint32_t e_lfanew = ReadU32LE(&image[0x3C]);
    if ((size_t)e_lfanew + 0x108 > image.size())
        return false;

    const uint8_t* nt = image.data() + e_lfanew;
    if (nt[0] != 'P' || nt[1] != 'E' || nt[2] != 0 || nt[3] != 0)
        return false;

    outStamp = ReadU32LE(nt + 8);
    outImageSize = ReadU32LE(nt + 0x50); // OptionalHeader.SizeOfImage for PE32+, enough for our use
    return true;
}
int main(int argc, char** argv)
{
    try
    {
        auto NormalizeConsolePath = [](std::string value)
        {
            const char* whitespace = " \t\r\n";
            const auto isAsciiLetter = [](char ch)
            {
                return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
            };
            const auto looksLikeDrivePathAt = [&](const std::string& text, size_t pos)
            {
                return pos + 2 < text.size()
                    && isAsciiLetter(text[pos])
                    && text[pos + 1] == ':'
                    && (text[pos + 2] == '\\' || text[pos + 2] == '/');
            };

            const size_t begin = value.find_first_not_of(whitespace);
            if (begin == std::string::npos)
                return std::string();

            const size_t end = value.find_last_not_of(whitespace);
            value = value.substr(begin, end - begin + 1);

            if (value.size() >= 2 && value.front() == '"' && value.back() == '"')
                value = value.substr(1, value.size() - 2);

            for (size_t i = 1; i <= 3 && i + 2 < value.size(); ++i)
            {
                if (looksLikeDrivePathAt(value, i))
                {
                    value.erase(0, i);
                    break;
                }
            }

            return value;
        };

        std::string dllPath;
        std::string metadataPath;
        std::string outputPath;

        if (argc >= 3)
        {
            dllPath = argv[1];
            metadataPath = argv[2];
        }
        else
        {
            std::cout << "请粘贴 GameAssembly.dll 路径并按 Enter:\n";
            std::getline(std::cin, dllPath);

            std::cout << "请输入 global-metadata.dat 路径并按 Enter:\n";
            std::getline(std::cin, metadataPath);
        }

        dllPath = NormalizeConsolePath(dllPath);
        metadataPath = NormalizeConsolePath(metadataPath);

        if (dllPath.empty())
            throw std::runtime_error("GameAssembly.dll path is empty.");
        if (metadataPath.empty())
            throw std::runtime_error("global-metadata.dat path is empty.");

        outputPath = dllPath;

        std::cout << "DLL:      " << dllPath << "\n";
        std::cout << "Metadata: " << metadataPath << "\n";
        std::cout << "Output:   " << outputPath << "\n";
        std::vector<uint8_t> dllBytes = ReadAllBytes(dllPath);
        std::vector<uint8_t> metadataPlain = ReadAllBytes(metadataPath);

        if (metadataPlain.size() < 0x20)
            throw std::runtime_error("Metadata too small.");

        //  sanity 检查
        uint32_t sanity = ReadU32LE(metadataPlain.data());
        if (sanity != 0xFAB11BAFu)
            throw std::runtime_error("Input metadata sanity mismatch.");

        uint64_t imageStamp = 0;
        uint64_t imageSize = 0;
        if (!ReadPeInfo(dllBytes, imageStamp, imageSize))
            throw std::runtime_error("Failed to read PE image info from dll.");

        const uint64_t buildSalt = MakeBuildSalt();
        const uint32_t metadataCrc = Crc32(metadataPlain.data(), metadataPlain.size());

        std::vector<uint8_t> metadataEncrypted = metadataPlain;

        std::vector<EncryptedChunkDescriptor> chunks =
            BuildRandomizedChunks((uint32_t)metadataEncrypted.size(), buildSalt);

        EncryptedManifestHeader mh{};
        mh.chunkCount = (uint32_t)chunks.size();
        mh.entryState = (uint32_t)(buildSalt % std::max<uint64_t>(1, (uint64_t)chunks.size()));
        mh.manifestFlags = 0;
        mh.reserved = 0;

        if (!RunChunkStateMachineEncrypt(
            metadataEncrypted.data(),
            (uint32_t)metadataEncrypted.size(),
            chunks.data(),
            (uint32_t)chunks.size(),
            mh.entryState,
            buildSalt,
            imageStamp,
            imageSize))
        {
            throw std::runtime_error("Metadata encryption failed.");
        }

        std::vector<uint8_t> manifest;
        manifest.resize(sizeof(EncryptedManifestHeader) + sizeof(EncryptedChunkDescriptor) * chunks.size());

        std::memcpy(manifest.data(), &mh, sizeof(mh));
        std::memcpy(
            manifest.data() + sizeof(EncryptedManifestHeader),
            chunks.data(),
            sizeof(EncryptedChunkDescriptor) * chunks.size());

        const uint32_t headerCrc = Crc32(manifest.data(), manifest.size());

        ObfuscateManifest(manifest.data(), (uint32_t)manifest.size(), buildSalt);

        EmbeddedMetadataFooterV2 footer{};
        footer.magic = kEmbeddedMetadataMagicV2;
        footer.version = kEmbeddedMetadataVersionV2;
        footer.flags = 0;
        footer.metadataOffset = (uint64_t)dllBytes.size();
        footer.metadataSize = (uint64_t)metadataEncrypted.size();
        footer.manifestOffset = footer.metadataOffset + footer.metadataSize;
        footer.manifestSize = (uint64_t)manifest.size();
        footer.buildSalt = buildSalt;
        footer.headerCrc = headerCrc;
        footer.metadataCrc = metadataCrc;

        std::vector<uint8_t> out = dllBytes;
        out.insert(out.end(), metadataEncrypted.begin(), metadataEncrypted.end());
        out.insert(out.end(), manifest.begin(), manifest.end());

        const uint8_t* footerBytes = reinterpret_cast<const uint8_t*>(&footer);
        out.insert(out.end(), footerBytes, footerBytes + sizeof(footer));

        WriteAllBytes(outputPath, out);

        std::cout << "Done.\n";
        std::cout << "Chunks: " << chunks.size() << "\n";
        std::cout << "Metadata size: " << metadataEncrypted.size() << "\n";
        std::cout << "Manifest size: " << manifest.size() << "\n";
        std::cout << "Output: " << outputPath << "\n";

#ifdef _DEBUG
        std::cout << "\nPress Enter to exit...";
        std::cin.get();
#endif
        return 0;
    }
    catch (const std::exception& e)
    {
        std::cerr << "Error: " << e.what() << "\n";
#ifdef _DEBUG
        std::cerr << "Press Enter to exit...";
        std::cin.get();
#endif
        return 2;
    }
}

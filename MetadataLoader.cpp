// MetadataLoader.cpp
#include "il2cpp-config.h"
#include "MetadataLoader.h"
#include "os/File.h"
#include "os/LibraryLoader.h"
#include "utils/Memory.h"

#if IL2CPP_TARGET_WINDOWS
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winnt.h>
#endif

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <vector>
#include <algorithm>

#if defined(_M_X64) || defined(__SSE2__)
#include <emmintrin.h>
#endif

namespace il2cpp
{
    namespace vm
    {

        // ------------------------------------------------------------
        // footer / manifest structures
        // ------------------------------------------------------------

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
            uint32_t headerCrc;     // crc of footer-excluded manifest header area or reserved
            uint32_t metadataCrc;   // crc32 of plaintext metadata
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
            uint8_t  opType;      // 0=xor128, 1=rot+xor, 2=wordmix+xor
            uint8_t  roundCount;  // 1..8
            uint8_t  tailMode;    // 0 none, 1 u32 xor, 2 u16+u8 xor
            uint8_t  nextRule;    // state transition selector
            uint32_t tailValue;
        };
#pragma pack(pop)

        // 不要用太直白的 ASCII magic
        static const uint64_t kEmbeddedMetadataMagicV2 = 0xD14C2A11B16F00DULL ^ 0x6A09E667F3BCC909ULL;
        static const uint32_t kEmbeddedMetadataVersionV2 = 2;

        // ------------------------------------------------------------
        // Small helpers
        // ------------------------------------------------------------

        static inline uint32_t ReadU32LE(const uint8_t* p)
        {
            uint32_t v;
            memcpy(&v, p, sizeof(v));
            return v;
        }

        static inline void WriteU32LE(uint8_t* p, uint32_t v)
        {
            memcpy(p, &v, sizeof(v));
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
            memcpy(out.bytes + 0, &s0, 8);
            memcpy(out.bytes + 8, &s1, 8);

            for (int i = 0; i < 16; ++i)
            {
                uint8_t a = (uint8_t)(s2 >> ((i & 7) * 8));
                uint8_t b = (uint8_t)(s3 >> (((15 - i) & 7) * 8));
                out.bytes[i] ^= (uint8_t)(a + (b ^ (uint8_t)(i * 17 + 31)));
            }

            return out;
        }

        // ------------------------------------------------------------
        // CRC32
        // ------------------------------------------------------------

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

        // ------------------------------------------------------------
        // Manifest obfuscation (light)
        // ------------------------------------------------------------

        static void DeobfuscateManifest(uint8_t* manifest, uint32_t manifestSize, uint64_t buildSalt)
        {
            if (!manifest || manifestSize == 0)
                return;

            for (uint32_t i = 0; i < manifestSize; ++i)
            {
                uint8_t s = (uint8_t)(buildSalt >> ((i & 7) * 8));
                uint8_t m = (uint8_t)(0x5D + i * 17);
                manifest[i] ^= (uint8_t)(s + m);
            }
        }


        static void ApplyRoundOp_Decrypt(uint8_t* data, uint32_t size, const RoundKey128& key, uint8_t opType, uint32_t seed)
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

            case 1: // reverse of encrypt's (x ^ k) rol r  => here ror then xor
            {
                for (uint32_t i = 0; i < size; ++i)
                {
                    uint8_t k = key.bytes[(i ^ seed) & 0x0F];
                    uint8_t r = (uint8_t)((seed + i) & 7);
                    uint8_t v = data[i];
                    v = (uint8_t)((v >> r) | (v << (8 - r)));
                    data[i] = (uint8_t)(v ^ k);
                }
                break;
            }

            case 2: // wordmix+xor, symmetric here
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
                    memcpy(&t16, p + size - 2, sizeof(t16));
                    t16 ^= (uint16_t)(tailValue & 0xFFFF);
                    memcpy(p + size - 2, &t16, sizeof(t16));
                }
                p[size - 1] ^= (uint8_t)(tailValue >> 24);
                break;

            default:
                break;
            }
        }

        // State machine driven decrypt
        
        static bool RunChunkStateMachineDecrypt(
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

                // IMPORTANT:
                // decrypt should reverse encryption round order
                for (int round = (int)d.roundCount - 1; round >= 0; --round)
                {
                    RoundKey128 rk = DeriveRoundKey(
                        buildSalt ^ (uint64_t)round,
                        metadataSize,
                        state,
                        d,
                        imageStamp,
                        imageSize);

                    ApplyRoundOp_Decrypt(
                        chunkPtr,
                        d.size,
                        rk,
                        (uint8_t)((d.opType + round) % 3),
                        d.opSeed ^ (uint32_t)(round * 0x45D9F3Bu));
                }

                ApplyTailFixup(chunkPtr, d.size, d.tailMode, d.tailValue);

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

        
        // Metadata structural validation
        

        static bool ValidateDecryptedMetadata(const uint8_t* data, uint32_t size, uint32_t expectedCrc)
        {
            if (!data || size < 0x20)
                return false;

            // IL2CPP metadata sanity / version
            const uint32_t sanity = ReadU32LE(data + 0);
            const uint32_t version = ReadU32LE(data + 4);

            //  sanity: 0xFAB11BAF
            if (sanity != 0xFAB11BAFu)
                return false;

            // 版本范围根据你项目可再收紧
            if (version < 20 || version > 40)
                return false;

            if (expectedCrc != 0)
            {
                if (Crc32(data, size) != expectedCrc)
                    return false;
            }

            return true;
        }

        
        // Windows-specific file loading helpers
        

#if IL2CPP_TARGET_WINDOWS

        static bool ReadFileRegion(FILE* f, uint64_t offset, void* outBuf, size_t size)
        {
            if (_fseeki64(f, (int64_t)offset, SEEK_SET) != 0)
                return false;
            return fread(outBuf, 1, size, f) == size;
        }

        static bool GetCurrentModuleImageInfo(uint64_t* imageStamp, uint64_t* imageSize, wchar_t* outPath, size_t outPathCount)
        {
            if (imageStamp) *imageStamp = 0;
            if (imageSize)  *imageSize = 0;
            if (outPath && outPathCount > 0) outPath[0] = L'\0';

            HMODULE hModule = GetModuleHandleW(L"GameAssembly.dll");
            if (!hModule)
                return false;

            if (outPath && outPathCount > 0)
            {
                DWORD len = GetModuleFileNameW(hModule, outPath, (DWORD)outPathCount);
                if (len == 0 || len >= outPathCount)
                    return false;
            }

            IMAGE_DOS_HEADER* dos = reinterpret_cast<IMAGE_DOS_HEADER*>(hModule);
            if (dos->e_magic != IMAGE_DOS_SIGNATURE)
                return false;

            IMAGE_NT_HEADERS* nt = reinterpret_cast<IMAGE_NT_HEADERS*>(
                reinterpret_cast<uint8_t*>(hModule) + dos->e_lfanew);

            if (nt->Signature != IMAGE_NT_SIGNATURE)
                return false;

            if (imageStamp) *imageStamp = nt->FileHeader.TimeDateStamp;
            if (imageSize)  *imageSize = nt->OptionalHeader.SizeOfImage;

            return true;
        }

#endif

        
        // Main replacement entry
       
        void* MetadataLoader::LoadMetadataFile(const char* fileName)
        {
            // 对 Windows 先走自定义嵌入 metadata 逻辑
#if IL2CPP_TARGET_WINDOWS
            IL2CPP_ASSERT(fileName != NULL);
            IL2CPP_ASSERT(strcmp(fileName, "global-metadata.dat") == 0);

            wchar_t modulePath[MAX_PATH] = {};
            uint64_t imageStamp = 0;
            uint64_t imageSize = 0;

            if (!GetCurrentModuleImageInfo(&imageStamp, &imageSize, modulePath, MAX_PATH))
                return NULL;

            FILE* f = _wfopen(modulePath, L"rb");
            if (!f)
                return NULL;

            if (_fseeki64(f, 0, SEEK_END) != 0)
            {
                fclose(f);
                return NULL;
            }

            int64_t fileSize = _ftelli64(f);
            if (fileSize < (int64_t)sizeof(EmbeddedMetadataFooterV2))
            {
                fclose(f);
                return NULL;
            }

            EmbeddedMetadataFooterV2 footer{};
            if (!ReadFileRegion(
                f,
                (uint64_t)(fileSize - (int64_t)sizeof(EmbeddedMetadataFooterV2)),
                &footer,
                sizeof(footer)))
            {
                fclose(f);
                return NULL;
            }

            if (footer.magic != kEmbeddedMetadataMagicV2)
            {
                fclose(f);
                return NULL;
            }

            if (footer.version != kEmbeddedMetadataVersionV2)
            {
                fclose(f);
                return NULL;
            }

            if (footer.metadataSize == 0 || footer.manifestSize == 0)
            {
                fclose(f);
                return NULL;
            }

            if (footer.metadataOffset + footer.metadataSize > (uint64_t)fileSize ||
                footer.manifestOffset + footer.manifestSize > (uint64_t)fileSize)
            {
                fclose(f);
                return NULL;
            }

            if (footer.manifestSize < sizeof(EncryptedManifestHeader))
            {
                fclose(f);
                return NULL;
            }

            uint8_t* metadataBuf = reinterpret_cast<uint8_t*>(IL2CPP_MALLOC((size_t)footer.metadataSize));
            uint8_t* manifestBuf = reinterpret_cast<uint8_t*>(IL2CPP_MALLOC((size_t)footer.manifestSize));

            if (!metadataBuf || !manifestBuf)
            {
                if (metadataBuf) IL2CPP_FREE(metadataBuf);
                if (manifestBuf) IL2CPP_FREE(manifestBuf);
                fclose(f);
                return NULL;
            }

            bool ok = ReadFileRegion(f, footer.metadataOffset, metadataBuf, (size_t)footer.metadataSize)
                && ReadFileRegion(f, footer.manifestOffset, manifestBuf, (size_t)footer.manifestSize);

            fclose(f);

            if (!ok)
            {
                IL2CPP_FREE(metadataBuf);
                IL2CPP_FREE(manifestBuf);
                return NULL;
            }

            DeobfuscateManifest(manifestBuf, (uint32_t)footer.manifestSize, footer.buildSalt);

            const EncryptedManifestHeader* mh =
                reinterpret_cast<const EncryptedManifestHeader*>(manifestBuf);

            const uint32_t maxChunks =
                (uint32_t)((footer.manifestSize - sizeof(EncryptedManifestHeader)) / sizeof(EncryptedChunkDescriptor));

            if (mh->chunkCount == 0 || mh->chunkCount > maxChunks)
            {
                IL2CPP_FREE(metadataBuf);
                IL2CPP_FREE(manifestBuf);
                return NULL;
            }

            const EncryptedChunkDescriptor* chunks =
                reinterpret_cast<const EncryptedChunkDescriptor*>(manifestBuf + sizeof(EncryptedManifestHeader));

            if (!RunChunkStateMachineDecrypt(
                metadataBuf,
                (uint32_t)footer.metadataSize,
                chunks,
                mh->chunkCount,
                mh->entryState,
                footer.buildSalt,
                imageStamp,
                imageSize))
            {
                IL2CPP_FREE(metadataBuf);
                IL2CPP_FREE(manifestBuf);
                return NULL;
            }

            IL2CPP_FREE(manifestBuf);

            if (!ValidateDecryptedMetadata(
                metadataBuf,
                (uint32_t)footer.metadataSize,
                footer.metadataCrc))
            {
                IL2CPP_FREE(metadataBuf);
                return NULL;
            }

            return metadataBuf;

#else
    // 非 Windows 平台先保留你原始逻辑
            std::string resourcesDirectory = utils::PathUtils::Combine(utils::Runtime::GetDataDir(), utils::StringView<char>("Metadata"));
            std::string resourceFilePath = utils::PathUtils::Combine(resourcesDirectory, utils::StringView<char>(fileName, strlen(fileName)));

            int error = 0;
            os::FileHandle* file = os::File::Open(resourceFilePath, kFileModeOpen, kFileAccessRead, kFileShareRead, kFileOptionsNone, &error);
            if (error != 0)
                return NULL;

            void* fileBuffer = utils::Memory::Malloc(os::File::GetLength(file, &error));
            os::File::Read(file, fileBuffer, os::File::GetLength(file, &error), &error);
            os::File::Close(file, &error);
            return fileBuffer;
#endif
        }
        void MetadataLoader::UnloadMetadataFile(void* fileBuffer)
        {
            if (fileBuffer != NULL)
                IL2CPP_FREE(fileBuffer);
        }

    } // namespace vm
} // namespace il2cpp
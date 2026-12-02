#include "volePSI/config.h"
#ifdef VOLE_PSI_ENABLE_SEAL
#include <boost/multiprecision/cpp_int.hpp>
#include "seal/seal.h"
#include "seal/util/ntt.h"
#include "seal/util/polyarithsmallmod.h"
#endif
#include "inner_product.h"

#ifdef VOLE_PSI_ENABLE_CPSI

#include "libOTe/TwoChooseOne/Silent/SilentOtExtSender.h"
#include "libOTe/TwoChooseOne/Silent/SilentOtExtReceiver.h"
#include "cryptoTools/Common/Aligned.h"

namespace volePSI
{
    namespace
    {
        u64 readPsiIpPrimeElement(const u8* src, u64 byteLength)
        {
            auto v = u64{};
            std::memcpy(&v, src, byteLength);
            return v;
        }

        u64 modAddPsiIp(u64 lhs, u64 rhs, u64 prime)
        {
            auto rem = prime - lhs;
            return rhs >= rem ? rhs - rem : lhs + rhs;
        }

        u64 modSubPsiIp(u64 lhs, u64 rhs, u64 prime)
        {
            return lhs >= rhs ? lhs - rhs : prime - (rhs - lhs);
        }

        u64 modNegPsiIp(u64 v, u64 prime)
        {
            return v ? prime - v : 0;
        }

        struct B2aField
        {
            using Wide = unsigned __int128;
            u64 prime;
            Wide threshold;

            explicit B2aField(u64 p) : prime(p), threshold((Wide(0) - p) % p) {}

            u64 pad(block key, u64 otIndex, B2aValueSide side, u64 branch) const
            {
                const oc::AES aes(key);
                // Distinct AES-PRF inputs for OT index, direction, branch and retry.
                const u64 domain = 0x4232410000000000ull | (u64(side) << 33)
                    | (branch << 32);
                for (u64 retry = 0; retry < (u64(1) << 32); ++retry)
                {
                    const block sample = aes.ecbEncBlock(block(domain | retry, otIndex));
                    const Wide value = (Wide(sample.get<u64>(1)) << 64) | sample.get<u64>(0);
                    if (value >= threshold)
                        return u64(value % prime);
                }
                throw std::runtime_error("B2A field sampler exhausted its counter");
            }
        };

        std::vector<B2aField> b2aFields(const PsiInnerproductConfig& config)
        {
            std::vector<B2aField> fields;
            fields.reserve(config.residueCount());
            for (u64 slot = 0; slot < config.residueCount(); ++slot)
            {
                const u64 prime = config.residuePrime(slot);
                if (prime < 2)
                    throw std::invalid_argument("invalid B2A field modulus");
                fields.emplace_back(prime);
            }
            return fields;
        }
    }

    Proto psiIpB2aValueOwner(
        const oc::BitVector& bitShare,
        oc::MatrixView<u8> values,
        oc::Matrix<u8>& arithmeticShare,
        const PsiInnerproductConfig& config,
        PRNG& prng,
        Socket& chl, B2aValueSide valueSide)
    {
#ifdef ENABLE_SILENTOT
        auto rowCount = values.rows();
        auto valueByteLength = values.cols();
        auto elemByteLength = config.shareByteLength();
        auto elemCount = valueByteLength / elemByteLength;
        auto otCount = rowCount * elemCount;
        auto otSender = oc::SilentOtExtSender{};
        auto rotKeys = oc::AlignedUnVector<std::array<block, 2>>{};
        auto corrections = std::vector<u8>{};

        if (config.mPrime < 2 ||
            elemByteLength > sizeof(u64) ||
            valueByteLength % elemByteLength ||
            bitShare.size() < rowCount)
        {
            co_await chl.close();
            throw RTE_LOC;
        }

        arithmeticShare.resize(rowCount, valueByteLength);
        rotKeys.resize(otCount);
        corrections.resize(otCount * elemByteLength);
        const auto fields = b2aFields(config);

        co_await otSender.genBaseOts(prng, chl);
        co_await otSender.send(rotKeys, prng, chl);

        for (u64 i = 0, k = 0; i < rowCount; ++i)
        {
            auto b = bitShare[i];
            for (u64 j = 0; j < valueByteLength; j += elemByteLength, ++k)
            {
                const auto& field = fields[(j / elemByteLength) % fields.size()];
                const u64 p = field.prime;
                const u64 x = readPsiIpPrimeElement(&values(i, j), elemByteLength) % p;
                const u64 pad0 = field.pad(rotKeys[k][0], k, valueSide, 0);
                const u64 pad1 = field.pad(rotKeys[k][1], k, valueSide, 1);
                const u64 owner = modSubPsiIp(b ? x : 0, pad0, p);
                const u64 delta = b ? modNegPsiIp(x, p) : x;
                const u64 correction = modSubPsiIp(modAddPsiIp(delta, pad0, p), pad1, p);
                writePsiIpPrimeElement(&arithmeticShare(i, j), elemByteLength, owner);
                writePsiIpPrimeElement(corrections.data() + k * elemByteLength,
                    elemByteLength, correction);
            }
        }

        co_await chl.send(std::move(corrections));
#else
        (void)valueSide;
        (void)bitShare;
        (void)values;
        (void)arithmeticShare;
        (void)config;
        (void)prng;
        co_await chl.close();
        throw RTE_LOC;
#endif
    }

    Proto psiIpB2aChoiceOwner(
        const oc::BitVector& bitShare,
        u64 rowCount,
        u64 valueByteLength,
        oc::Matrix<u8>& arithmeticShare,
        const PsiInnerproductConfig& config,
        PRNG& prng,
        Socket& chl, B2aValueSide valueSide)
    {
#ifdef ENABLE_SILENTOT
        auto elemByteLength = config.shareByteLength();
        auto elemCount = valueByteLength / elemByteLength;
        auto otCount = rowCount * elemCount;
        auto choices = oc::BitVector{};
        auto otReceiver = oc::SilentOtExtReceiver{};
        auto selectedKeys = oc::AlignedUnVector<block>{};
        auto corrections = std::vector<u8>{};

        if (config.mPrime < 2 ||
            elemByteLength > sizeof(u64) ||
            valueByteLength % elemByteLength ||
            bitShare.size() < rowCount)
        {
            co_await chl.close();
            throw RTE_LOC;
        }

        arithmeticShare.resize(rowCount, valueByteLength);
        choices.resize(otCount);
        selectedKeys.resize(otCount);
        corrections.resize(otCount * elemByteLength);
        const auto fields = b2aFields(config);

        for (u64 i = 0, k = 0; i < rowCount; ++i)
        {
            auto b = bitShare[i];
            for (u64 j = 0; j < elemCount; ++j, ++k)
                choices[k] = b;
        }

        co_await otReceiver.genBaseOts(prng, chl);
        co_await otReceiver.receive(choices, selectedKeys, prng, chl);
        co_await chl.recv(corrections);

        for (u64 i = 0, k = 0; i < rowCount; ++i)
        {
            for (u64 j = 0; j < valueByteLength; j += elemByteLength, ++k)
            {
                auto choice = static_cast<u64>(choices[k]);
                const auto& field = fields[(j / elemByteLength) % fields.size()];
                const u64 correction = readPsiIpPrimeElement(
                    corrections.data() + k * elemByteLength, elemByteLength);
                const auto pad = field.pad(selectedKeys[k], k, valueSide, choice);
                const u64 value = choice ? modAddPsiIp(correction, pad, field.prime) : pad;

                writePsiIpPrimeElement(
                    &arithmeticShare(i, j),
                    elemByteLength,
                    value);
            }
        }
#else
        (void)valueSide;
        (void)bitShare;
        (void)rowCount;
        (void)valueByteLength;
        (void)arithmeticShare;
        (void)config;
        (void)prng;
        co_await chl.close();
        throw RTE_LOC;
#endif
    }

    void psiIpAddPrimeShares(
        oc::MatrixView<u8> lhs,
        oc::MatrixView<u8> rhs,
        oc::Matrix<u8>& out,
        const PsiInnerproductConfig& config)
    {
        auto elemByteLength = config.shareByteLength();

        if (lhs.rows() != rhs.rows() || lhs.cols() != rhs.cols() || lhs.cols() % elemByteLength)
            throw RTE_LOC;

        out.resize(lhs.rows(), lhs.cols());

        for (u64 i = 0; i < lhs.rows(); ++i)
        {
            for (u64 j = 0; j < lhs.cols(); j += elemByteLength)
            {
                auto a = readPsiIpPrimeElement(&lhs(i, j), elemByteLength);
                auto b = readPsiIpPrimeElement(&rhs(i, j), elemByteLength);
                writePsiIpPrimeElement(&out(i, j), elemByteLength,
                    modAddPsiIp(a, b, config.residuePrime(j / elemByteLength)));
            }
        }
    }
}

#endif

#if defined(VOLE_PSI_ENABLE_CPSI) && defined(VOLE_PSI_ENABLE_SEAL)

#include <sstream>

namespace volePSI
{
    namespace
    {
        u64 readElement(const u8* src, u64 bytes)
        {
            u64 value = 0;
            std::memcpy(&value, src, bytes);
            return value;
        }

        u64 addMod(u64 a, u64 b, u64 p)
        {
            auto remainder = p - a;
            return b >= remainder ? b - remainder : a + b;
        }

        u64 mulMod(u64 a, u64 b, u64 p)
        {
            return static_cast<u64>((static_cast<unsigned __int128>(a) * b) % p);
        }

        u64 sampleField(PRNG& prng, u64 p)
        {
            auto threshold = (u64(0) - p) % p;
            for (;;)
            {
                auto value = prng.get<u64>();
                if (value >= threshold)
                    return value % p;
            }
        }

        template<typename T>
        std::vector<u8> saveSeal(const T& object)
        {
            std::ostringstream stream(std::ios::binary);
            object.save(stream, seal::compr_mode_type::none);
            auto bytes = stream.str();
            return std::vector<u8>(bytes.begin(), bytes.end());
        }

        std::istringstream loadStream(const std::vector<u8>& bytes)
        {
            return std::istringstream(
                std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size()),
                std::ios::binary);
        }

        seal::EncryptionParameters makeParameters(const PsiInnerproductConfig& config)
        {
            if (config.mPrime < 2 || config.mSealPolyModulusDegree < 1024)
                throw std::invalid_argument("invalid BGV parameters");
            seal::EncryptionParameters parms(seal::scheme_type::bgv);
            parms.set_poly_modulus_degree(config.mSealPolyModulusDegree);
            parms.set_coeff_modulus(seal::CoeffModulus::Create(config.mSealPolyModulusDegree, config.mSealCoeffModulusBits));
            parms.set_plain_modulus(config.mPrime);
            return parms;
        }

        seal::Plaintext encodeScalar(u64 value)
        {
            return seal::Plaintext(value ? seal::util::uint_to_hex_string(&value, 1) : "0");
        }

        struct Encoding
        {
            bool batching = false;
            u64 slots = 1;
        };

        Encoding encodingFor(const seal::SEALContext& context)
        {
            auto batching = context.first_context_data()->qualifiers().using_batching;
            return { batching, batching ? context.first_context_data()->parms().poly_modulus_degree() : 1 };
        }

        seal::Plaintext encodeChunk(const std::vector<u64>& values, u64 offset, u64 used,
            const Encoding& encoding, seal::BatchEncoder* encoder)
        {
            if (!encoding.batching)
                return encodeScalar(values[offset]);
            std::vector<u64> slots(encoding.slots, 0);
            std::copy_n(values.begin() + offset, used, slots.begin());
            seal::Plaintext plain;
            encoder->encode(slots, plain);
            return plain;
        }
    }

    namespace
    {
        using u128 = unsigned __int128;

        // Return 0 if the BGV return level cannot accommodate the flood.
        unsigned floodBitCount(const seal::SEALContext& context, u64 chunks, u64 residues)
        {
            using boost::multiprecision::cpp_int;
            auto input = context.first_context_data();
            if (!context.parameters_set() || !input->next_context_data() || !chunks || !residues)
                return 0;
            const cpp_int n = input->parms().poly_modulus_degree();
            const cpp_int p = input->parms().plain_modulus().value();
            const cpp_int dropped = input->parms().coeff_modulus().back().value();
            // SEAL's |e_i| <= 21 bounds the products and fresh Enc(0) before
            // switching. Each of the two switches adds at most (N+1)*p.
            const cpp_int before = chunks * (22 * n * p + 1) + 42 * n + 21;
            const cpp_int error = (before + dropped - 1) / dropped + 2 * (n + 1) + 1;
            // Choose 2^bits so the joint error-shift bound 2*error*N*k / 2^bits <= 2^-40.
            const unsigned bits = 40 + 1 + boost::multiprecision::msb(2 * error * n * residues - 1);
            cpp_int q = 1;
            for (const auto& prime : input->next_context_data()->parms().coeff_modulus())
                q *= prime.value();
            const cpp_int maxPhase = p * (error + (cpp_int(1) << (bits - 1)) + 1);
            return bits < 128 && 2 * maxPhase < q ? bits : 0;
        }

        u64 modInvPsiIp(u64 a, u64 m)
        {
            auto r = u64{1}, b = a % m, e = m - 2;
            while (e)
            {
                if (e & 1) r = u64((u128(r) * b) % m);
                b = u64((u128(b) * b) % m);
                e >>= 1;
            }
            return r;
        }

        // Garner reconstruction of x < prod(primes) from x mod primes[j].
        u128 crtCombine(span<const u64> residues, span<const u64> primes)
        {
            auto x = u128(residues[0]);
            auto modulus = u128(primes[0]);
            for (u64 j = 1; j < primes.size(); ++j)
            {
                auto pj = primes[j];
                auto cur = u64(x % pj);
                auto diff = residues[j] >= cur ? residues[j] - cur : pj - (cur - residues[j]);
                auto t = u64((u128(diff) * modInvPsiIp(u64(modulus % pj), pj)) % pj);
                x += modulus * t;
                modulus *= pj;
            }
            return x;
        }

        // Copy the residue-j column block out of an RNS share matrix.
        oc::Matrix<u8> residueSlice(oc::MatrixView<u8> share, u64 slot, u64 width)
        {
            oc::Matrix<u8> out(share.rows(), width);
            for (u64 i = 0; i < share.rows(); ++i)
                std::memcpy(&out(i, 0), &share(i, slot * width), width);
            return out;
        }
    }

    Proto psiIpHeReceiver(span<const u64> receiverPayload,
        const RsCpsiReceiver::Sharing& sharing, oc::MatrixView<u8> arithmeticShare,
        const PsiInnerproductConfig& config, Socket& chl)
    {
        if (receiverPayload.size() != sharing.mMapping.size() ||
            arithmeticShare.cols() != config.shareByteLength())
        {
            co_await chl.close();
            throw RTE_LOC;
        }
        std::vector<u64> aligned(arithmeticShare.rows(), 0);
        for (u64 inputIdx = 0; inputIdx < receiverPayload.size(); ++inputIdx)
        {
            auto outputRowIdx = sharing.mMapping[inputIdx];
            if (outputRowIdx >= aligned.size())
            {
                co_await chl.close();
                throw RTE_LOC;
            }
            aligned[outputRowIdx] = receiverPayload[inputIdx] % config.mPrime;
        }

        auto parms = makeParameters(config);
        auto context = seal::SEALContext(parms, true, config.mSealEnforceSecurity ? seal::sec_level_type::tc128 : seal::sec_level_type::none);
        if (!context.parameters_set())
        {
            co_await chl.close();
            throw std::invalid_argument(context.parameter_error_message());
        }
        auto encoding = encodingFor(context);
        u64 chunkCount = (aligned.size() + encoding.slots - 1) / encoding.slots;
        const auto floodBits = floodBitCount(context, chunkCount, config.residueCount());
        if (chunkCount && !floodBits)
        {
            co_await chl.close();
            throw std::invalid_argument("insufficient BGV modulus for noise flooding");
        }
        auto encoder = encoding.batching ? std::make_unique<seal::BatchEncoder>(context) : nullptr;
        seal::KeyGenerator keygen(context);
        auto secretKey = keygen.secret_key();
        seal::Encryptor encryptor(context, secretKey);

        auto parameterBytes = saveSeal(parms);
        co_await chl.send(std::move(parameterBytes));
        co_await chl.send(chunkCount);
        if (chunkCount)
            co_await chl.send(saveSeal(keygen.create_public_key()));
        for (u64 chunk = 0; chunk < chunkCount; ++chunk)
        {
            auto offset = chunk * encoding.slots;
            auto used = std::min<u64>(encoding.slots, aligned.size() - offset);
            auto plain = encodeChunk(aligned, offset, used, encoding, encoder.get());
            seal::Serializable<seal::Ciphertext> encrypted = encryptor.encrypt_symmetric(plain);
            auto ciphertextBytes = saveSeal(encrypted);
            co_await chl.send(std::move(ciphertextBytes));
        }

        seal::Decryptor decryptor(context, secretKey);
        u64 maskedInnerProduct = 0;
        if (chunkCount)
        {
            std::vector<u8> bytes;
            co_await chl.recvResize(bytes);
            auto stream = loadStream(bytes);
            seal::Ciphertext encrypted;
            encrypted.load(context, stream);
            seal::Plaintext plain;
            if (config.mReportNoiseBudget)
                std::cerr << "HE_NOISE prime=" << config.mPrime << " N=" << config.mSealPolyModulusDegree
                          << " phase=post_flood return_q_bits="
                          << context.get_context_data(encrypted.parms_id())->total_coeff_modulus_bit_count()
                          << " flood_bits=" << floodBits
                          << " chunks=" << chunkCount << " budget=" << decryptor.invariant_noise_budget(encrypted) << std::endl;
            decryptor.decrypt(encrypted, plain);
            std::vector<u64> decoded;
            if (encoding.batching)
                encoder->decode(plain, decoded);
            else
                decoded.push_back(plain[0] % config.mPrime);
            for (u64 value : decoded)
                maskedInnerProduct = addMod(maskedInnerProduct, value % config.mPrime, config.mPrime);
        }
        for (u64 row = 0; row < aligned.size(); ++row)
        {
            auto receiverShare = readElement(&arithmeticShare(row, 0), config.shareByteLength()) % config.mPrime;
            maskedInnerProduct = addMod(maskedInnerProduct,
                mulMod(aligned[row], receiverShare, config.mPrime), config.mPrime);
        }
        co_await chl.send(maskedInnerProduct);
    }

    Proto psiIpHeSender(oc::MatrixView<u8> arithmeticShare, u64& result,
        const PsiInnerproductConfig& config, PRNG& prng, Socket& chl)
    {
        if (arithmeticShare.cols() != config.shareByteLength())
        {
            co_await chl.close();
            throw RTE_LOC;
        }
        std::vector<u8> parameterBytes;
        co_await chl.recvResize(parameterBytes);
        auto parameterStream = loadStream(parameterBytes);
        seal::EncryptionParameters parms;
        parms.load(parameterStream);
        if (parms.parms_id() != makeParameters(config).parms_id())
        {
            co_await chl.close();
            throw std::invalid_argument("receiver supplied unexpected BGV parameters");
        }
        auto context = seal::SEALContext(parms, true, config.mSealEnforceSecurity ? seal::sec_level_type::tc128 : seal::sec_level_type::none);
        seal::Evaluator evaluator(context);
        auto encoding = encodingFor(context);
        auto encoder = encoding.batching ? std::make_unique<seal::BatchEncoder>(context) : nullptr;
        u64 chunkCount = 0;
        co_await chl.recv(chunkCount);
        auto expectedChunks = (arithmeticShare.rows() + encoding.slots - 1) / encoding.slots;
        if (chunkCount != expectedChunks)
        {
            co_await chl.close();
            throw std::invalid_argument("unexpected ciphertext count");
        }
        seal::PublicKey publicKey;
        const auto floodBits = floodBitCount(context, chunkCount, config.residueCount());
        if (chunkCount)
        {
            if (!floodBits)
            {
                co_await chl.close();
                throw std::invalid_argument("insufficient BGV modulus for noise flooding");
            }
            std::vector<u8> bytes;
            co_await chl.recvResize(bytes);
            auto stream = loadStream(bytes);
            publicKey.load(context, stream);
        }

        std::vector<u64> senderShares(arithmeticShare.rows()), masks(arithmeticShare.rows());
        u64 maskSum = 0;
        for (u64 i = 0; i < arithmeticShare.rows(); ++i)
        {
            senderShares[i] = readElement(&arithmeticShare(i, 0), config.shareByteLength()) % config.mPrime;
            masks[i] = sampleField(prng, config.mPrime);
            maskSum = addMod(maskSum, masks[i], config.mPrime);
        }
        seal::Ciphertext accumulated;
        for (u64 chunk = 0; chunk < chunkCount; ++chunk)
        {
            std::vector<u8> bytes;
            co_await chl.recvResize(bytes);
            auto stream = loadStream(bytes);
            seal::Ciphertext encryptedData;
            encryptedData.load(context, stream);
            if (encryptedData.parms_id() != context.first_parms_id() || encryptedData.size() != 2 ||
                encryptedData.correction_factor() != 1)
            {
                co_await chl.close();
                throw std::invalid_argument("expected fresh BGV input at the first data level");
            }
            auto offset = chunk * encoding.slots;
            auto used = std::min<u64>(encoding.slots, arithmeticShare.rows() - offset);
            auto sharePlain = encodeChunk(senderShares, offset, used, encoding, encoder.get());
            auto maskPlain = encodeChunk(masks, offset, used, encoding, encoder.get());
            evaluator.multiply_plain_inplace(encryptedData, sharePlain);
            evaluator.sub_plain_inplace(encryptedData, maskPlain);
            if (chunk)
                evaluator.add_inplace(accumulated, encryptedData);
            else
                accumulated = std::move(encryptedData);
        }
        if (chunkCount)
        {
            evaluator.mod_switch_to_next_inplace(accumulated);
            const auto level = context.get_context_data(accumulated.parms_id());
            const auto degree = parms.poly_modulus_degree();
            seal::Ciphertext zero;
            seal::Encryptor(context, publicKey).encrypt_zero(level->parms_id(), zero);
            zero.correction_factor() = accumulated.correction_factor();

            // Sample one centered F per coefficient; use the same F in every
            // RNS limb. Adding Enc(0) + NTT(p*F) preserves the plaintext.
            const u128 half = u128(1) << (floodBits - 1);
            const u128 mask = 2 * half - 1;
            std::vector<u128> coins(degree);
            auto rng = seal::UniformRandomGeneratorFactory::DefaultFactory()->create();
            rng->generate(degree * sizeof(u128), reinterpret_cast<seal::seal_byte*>(coins.data()));
            std::vector<u64> noise(degree);
            for (size_t j = 0; j < accumulated.coeff_modulus_size(); ++j)
            {
                const auto& q = level->parms().coeff_modulus()[j];
                const u64 center = half % q.value();
                for (size_t i = 0; i < degree; ++i)
                {
                    const u64 sample = (coins[i] & mask) % q.value();
                    noise[i] = mulMod(seal::util::sub_uint_mod(sample, center, q), config.mPrime, q.value());
                }
                seal::util::ntt_negacyclic_harvey(noise.data(), level->small_ntt_tables()[j]);
                auto c0 = zero.data(0) + j * degree;
                seal::util::add_poly_coeffmod(c0, noise.data(), degree, q, c0);
            }
            evaluator.add_inplace(accumulated, zero);
            co_await chl.send(saveSeal(accumulated));
        }
        u64 maskedInnerProduct = 0;

        co_await chl.recv(maskedInnerProduct);
        result = addMod(maskedInnerProduct % config.mPrime, maskSum, config.mPrime);
    }

    Proto psiIpHeSenderRns(oc::MatrixView<u8> arithmeticShare, unsigned __int128& result,
        const PsiInnerproductConfig& config, PRNG& prng, Socket& chl)
    {
        auto k = config.residueCount();
        auto width = config.shareByteLength();
        auto residues = std::vector<u64>(k, 0);
        auto primes = std::vector<u64>{};
        for (u64 j = 0; j < k; ++j)
            primes.push_back(config.residuePrime(j));

        for (u64 j = 0; j < k; ++j)
        {
            auto cfg = config;
            cfg.mPrime = primes[j];
            auto slice = residueSlice(arithmeticShare, j, width);
            co_await psiIpHeSender(slice, residues[j], cfg, prng, chl);
        }
        result = crtCombine(residues, primes);
    }

    Proto psiIpHeReceiverRns(span<const u64> receiverPayload,
        const RsCpsiReceiver::Sharing& sharing, oc::MatrixView<u8> arithmeticShare,
        const PsiInnerproductConfig& config, Socket& chl)
    {
        auto k = config.residueCount();
        auto width = config.shareByteLength();
        for (u64 j = 0; j < k; ++j)
        {
            auto cfg = config;
            cfg.mPrime = config.residuePrime(j);
            auto slice = residueSlice(arithmeticShare, j, width);
            co_await psiIpHeReceiver(receiverPayload, sharing, slice, cfg, chl);
        }
    }


    bool psiIpSealParamsValid(const PsiInnerproductConfig& config)
    {
        try
        {
            for (u64 j = 0; j < config.residueCount(); ++j)
            {
                auto cfg = config;
                cfg.mPrime = config.residuePrime(j);
                seal::SEALContext ctx(makeParameters(cfg), true,
                    cfg.mSealEnforceSecurity ? seal::sec_level_type::tc128 : seal::sec_level_type::none);
                if (!floodBitCount(ctx, 1, config.residueCount()))
                    return false;
            }
            return true;
        }
        catch (...) { return false; }
    }

}

#endif

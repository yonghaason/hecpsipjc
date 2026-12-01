#pragma once

#include "cryptoTools/Common/block.h"

#include <array>
#include <cstdint>
#include <cstring>

namespace volePSI
{
    // Arithmetic in Z/(2^84), serialized in 11 little-endian bytes.
    using UInt84Bytes = std::array<uint8_t, 11>;
    using UInt128 = unsigned __int128;
    constexpr UInt128 UInt84Mask = (UInt128(1) << 84) - 1;

    inline UInt128 load84(const void* source)
    {
        UInt128 value = 0;
        std::memcpy(&value, source, sizeof(UInt84Bytes));
        return value & UInt84Mask;
    }

    inline UInt84Bytes store84(UInt128 value)
    {
        UInt84Bytes bytes{};
        value &= UInt84Mask;
        std::memcpy(bytes.data(), &value, bytes.size());
        return bytes;
    }

    inline UInt84Bytes operator+(const UInt84Bytes& lhs, const UInt84Bytes& rhs)
    {
        return store84(load84(lhs.data()) + load84(rhs.data()));
    }

    inline UInt84Bytes operator-(const UInt84Bytes& lhs, const UInt84Bytes& rhs)
    {
        return store84(load84(lhs.data()) - load84(rhs.data()));
    }

    inline UInt84Bytes operator-(const UInt84Bytes& value)
    {
        return store84(-load84(value.data()));
    }

    inline UInt84Bytes wTrunc(const osuCrypto::block& key)
    {
        return store84(load84(&key));
    }

    inline UInt84Bytes wShl(const UInt84Bytes& value, uint64_t bits)
    {
        return store84(load84(value.data()) << bits);
    }

    inline UInt84Bytes wMul(const UInt84Bytes& lhs, const UInt84Bytes& rhs)
    {
        return store84(load84(lhs.data()) * load84(rhs.data()));
    }
}

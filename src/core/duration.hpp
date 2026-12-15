#pragma once

#include <chrono>
#include <climits>
#include <cstdint>
#include <optional>
#include <string>

// "12h", "30m", "45s" or bare seconds, for --ttl. Bounded far below what
// would overflow time_t when added to the current time.
inline std::optional<std::chrono::seconds> ParseDuration(const std::string &text)
{
    constexpr std::uint64_t MaxSeconds = UINT_MAX;
    constexpr std::uint64_t SecondsPerMinute = 60;
    constexpr std::uint64_t SecondsPerHour = 3600;

    std::uint64_t value = 0;
    size_t index = 0;

    for (; index < text.size() && text[index] >= '0' && text[index] <= '9'; ++index)
    {
        value = (value * 10) + static_cast<std::uint64_t>(text[index] - '0');
        if (value > MaxSeconds)
        {
            return std::nullopt;
        }
    }

    if (index == 0 || value == 0)
    {
        return std::nullopt;
    }

    const std::string unit = text.substr(index);
    std::uint64_t scale = 0;

    if (unit.empty() || unit == "s")
    {
        scale = 1;
    }
    else if (unit == "m")
    {
        scale = SecondsPerMinute;
    }
    else if (unit == "h")
    {
        scale = SecondsPerHour;
    }
    else
    {
        return std::nullopt;
    }

    if (value > MaxSeconds / scale)
    {
        return std::nullopt;
    }

    return std::chrono::seconds(static_cast<std::chrono::seconds::rep>(value * scale));
}

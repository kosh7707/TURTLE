#pragma once
#include <cstddef>
#include <string_view>

namespace turtle::submission {

inline constexpr std::size_t max_transport_rows = 16384;
inline constexpr std::string_view transport_header =
    "direction,start_ns,end_ns,requested,result,cf_record_end";

} // namespace turtle::submission

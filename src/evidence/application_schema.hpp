#pragma once
#include <array>
#include <string_view>

namespace turtle::submission {

inline constexpr std::string_view application_header =
    "event,message,bytes,hex,read_call,read_return_ns,stream_begin,stream_end,event_ns";
inline constexpr std::array read_witness_fields{
    "read_call", "read_return_ns", "stream_begin", "stream_end"};

} // namespace turtle::submission

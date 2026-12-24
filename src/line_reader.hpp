#pragma once

#include <cstddef>
#include <istream>
#include <optional>
#include <string_view>
#include <vector>

namespace canwhy {

// Splits a stream into lines with a fixed amount of memory. A line longer than the buffer is cut to it.
class LineReader {
  public:
    static constexpr std::size_t kDefaultBufferSize = std::size_t{1} << 18;

    explicit LineReader(std::istream& input, std::size_t bufferSize = kDefaultBufferSize);

    // The line without its newline, valid until the next call. Nothing at the end of the stream.
    std::optional<std::string_view> next();

  private:
    bool fill();

    std::istream& input_;
    std::vector<char> buffer_;
    std::size_t begin_ = 0;
    std::size_t end_ = 0;
    bool insideCutLine_ = false;
};

}  // namespace canwhy

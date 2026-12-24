#include "line_reader.hpp"

#include <algorithm>

namespace canwhy {

LineReader::LineReader(std::istream& input, std::size_t bufferSize) : input_(input), buffer_(bufferSize) {}

std::optional<std::string_view> LineReader::next() {
    for (;;) {
        const std::string_view unread(buffer_.data() + begin_, end_ - begin_);
        const std::size_t newline = unread.find('\n');
        if (newline != std::string_view::npos) {
            begin_ += newline + 1;
            if (!insideCutLine_) {
                return unread.substr(0, newline);
            }
            insideCutLine_ = false;
            continue;
        }
        const bool bufferIsFull = unread.size() == buffer_.size();
        if (!bufferIsFull && fill()) {
            continue;
        }
        begin_ = end_;
        const bool alreadyReturned = insideCutLine_;
        insideCutLine_ = bufferIsFull;
        if (!alreadyReturned && !unread.empty()) {
            return unread;
        }
        if (!bufferIsFull) {
            return std::nullopt;
        }
    }
}

// Moves the unread part to the front and reads more after it. Returns false at the end of the stream.
bool LineReader::fill() {
    std::copy(buffer_.begin() + static_cast<std::ptrdiff_t>(begin_),
              buffer_.begin() + static_cast<std::ptrdiff_t>(end_), buffer_.begin());
    end_ -= begin_;
    begin_ = 0;
    input_.read(buffer_.data() + end_, static_cast<std::streamsize>(buffer_.size() - end_));
    end_ += static_cast<std::size_t>(input_.gcount());
    return input_.gcount() > 0;
}

}  // namespace canwhy

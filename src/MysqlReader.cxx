// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "MysqlReader.hxx"
#include "MysqlHandler.hxx"
#include "MysqlProtocol.hxx"
#include "event/net/BufferedSocket.hxx"

#include <cassert>

MysqlReader::ProcessResult
MysqlReader::Process(BufferedSocket &socket) noexcept
{
	while (true) {
		if (ignore_remaining > 0) {
			/* we need to flush the "ignore_remaining"
			   before we can continue processing any input
			   here */

			switch (Flush(socket)) {
			case FlushResult::DRAINED:
				assert(forward_remaining == 0);
				assert(ignore_remaining == 0);
				/* all scheduled data has been flushed
				   - we can continue processing more
				   input */
				break;

			case FlushResult::BLOCKING:
				return ProcessResult::BLOCKING;

			case FlushResult::MORE:
				return ProcessResult::MORE;

			case FlushResult::CLOSED:
				return ProcessResult::CLOSED;
			}
		}

		const auto r = socket.ReadBuffer();
		if (r.empty())
			return ProcessResult::OK;

		if (r.size() <= forward_remaining)
			return ProcessResult::MORE;

		const auto src = r.subspan(forward_remaining);

		const auto &header = *(const Mysql::PacketHeader *)src.data();
		if (src.size() < sizeof(header))
			/* need more data to complete the header */
			return ProcessResult::MORE;

		const std::size_t total_payload_size = header.GetLength();
		const std::size_t total_packet_size = sizeof(header) + total_payload_size;
		const bool more_frames = total_payload_size == Mysql::MAX_PACKET_LENGTH;

		if (continuation != Continuation::NONE) {
			/* handle this continuation frame like the
			   frame it continues */
			if (continuation == Continuation::FORWARD)
				forward_remaining += total_packet_size;
			else
				ignore_remaining = total_packet_size;

			if (!more_frames)
				continuation = Continuation::NONE;
			continue;
		}

		auto payload = src.subspan(sizeof(header));

		bool complete = true;
		if (payload.size() < total_payload_size)
			complete = false;
		else
			payload = payload.first(total_payload_size);

		if (!complete && (!socket.IsFull() || forward_remaining > 0))
			/* incomplete payload, but the buffer would be able to
			   hold more */
			return ProcessResult::MORE;

		switch (handler.OnMysqlPacket(header.number, payload,
					      complete && !more_frames)) {
		case MysqlHandler::Result::FORWARD:
			forward_remaining += total_packet_size;
			if (more_frames)
				continuation = Continuation::FORWARD;
			break;

		case MysqlHandler::Result::BLOCKING:
			if (HasPendingForward()) {
				/* the handler may have refused to
				   handle this packet until previously
				   forwarded data has been flushed;
				   flush it and try again */
				switch (Flush(socket)) {
				case FlushResult::DRAINED:
					/* try again */
					continue;

				case FlushResult::BLOCKING:
					return ProcessResult::BLOCKING;

				case FlushResult::MORE:
					return ProcessResult::MORE;

				case FlushResult::CLOSED:
					return ProcessResult::CLOSED;
				}
			}

			return ProcessResult::BLOCKING;

		case MysqlHandler::Result::IGNORE:
			ignore_remaining = total_packet_size;
			if (more_frames)
				continuation = Continuation::IGNORE;
			break;

		case MysqlHandler::Result::CLOSED:
			return ProcessResult::CLOSED;
		}
	}
}

MysqlReader::FlushResult
MysqlReader::Flush(BufferedSocket &socket) noexcept
{
	if (forward_remaining > 0) {
		switch (auto result = FlushForward(socket)) {
		case FlushResult::DRAINED:
			assert(forward_remaining == 0);
			break;

		case FlushResult::MORE:
			socket.ScheduleRead();
			return result;

		case FlushResult::BLOCKING:
		case FlushResult::CLOSED:
			return result;
		}
	}

	if (FlushIgnore(socket))
		return FlushResult::DRAINED;

	socket.ScheduleRead();
	return FlushResult::MORE;
}

inline MysqlReader::FlushResult
MysqlReader::FlushForward(BufferedSocket &socket) noexcept
{
	assert(forward_remaining > 0);

	const auto src = socket.ReadBuffer();
	if (src.empty())
		return FlushResult::MORE;

	const auto raw = src.first(std::min(src.size(), forward_remaining));

	auto [result, consumed] = handler.OnMysqlRaw(raw);
	switch (result) {
	case MysqlHandler::RawResult::OK:
		if (consumed == 0)
			return FlushResult::BLOCKING;

		forward_remaining -= consumed;
		socket.DisposeConsumed(consumed);
		break;

	case MysqlHandler::RawResult::CLOSED:
		assert(consumed == 0);
		return FlushResult::CLOSED;
	}

	return forward_remaining == 0 ? FlushResult::DRAINED : FlushResult::MORE;
}

inline bool
MysqlReader::FlushIgnore(BufferedSocket &socket) noexcept
{
	assert(forward_remaining == 0);

	if (ignore_remaining == 0)
		return true;

	const auto src = socket.ReadBuffer();
	if (src.empty())
		return false;

	if (src.size() >= ignore_remaining) {
		socket.DisposeConsumed(ignore_remaining);
		ignore_remaining = 0;
		return true;
	} else {
		socket.DisposeConsumed(src.size());
		ignore_remaining -= src.size();
		return false;
	}
}

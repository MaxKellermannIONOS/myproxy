// SPDX-License-Identifier: BSD-2-Clause
// Copyright CM4all GmbH
// author: Max Kellermann <max.kellermann@ionos.com>

#include "Ed25519.hxx"
#include "MysqlSerializer.hxx"
#include "lib/sodium/CoreEd25519.hxx"
#include "lib/sodium/ScalarMultEd25519.hxx"
#include "lib/sodium/SHA512.hxx"
#include "util/SpanCast.hxx"

#include <stdexcept>

[[gnu::pure]]
static auto
SHA512(std::span<const std::byte> a, std::span<const std::byte> b) noexcept
{
	SHA512State state;
	state.Update(a);
	state.Update(b);
	return state.Final();
}

[[gnu::pure]]
static auto
SHA512(std::span<const std::byte> a, std::span<const std::byte> b,
       std::span<const std::byte> c) noexcept
{
	SHA512State state;
	state.Update(a);
	state.Update(b);
	state.Update(c);
	return state.Final();
}

namespace Mysql {

std::span<const std::byte>
ClientEd25519::GenerateResponse(std::string_view password,
				std::span<const std::byte> password_sha1,
				std::span<const std::byte> data1,
				std::span<const std::byte> data2)
{
	static_assert(sizeof(sig) == sizeof(Ed25519Point) + sizeof(Ed25519Scalar));

	if (password.empty() && !password_sha1.empty())
		throw std::invalid_argument{"Need clear-text password"};

	std::array<std::byte, 32> m;
	if (data1.size() + data2.size() != m.size())
		throw std::invalid_argument{"Malformed auth_plugin_data"};

	std::copy(data2.begin(), data2.end(),
		  std::copy(data1.begin(), data1.end(), m.begin()));

	auto az = SHA512(AsBytes(password));
	az[0] &= std::byte{248};
	az[31] &= std::byte{63};
	az[31] |= std::byte{64};

	const auto az_first = std::span{az}.first<32>();
	const auto az_second = std::span{az}.subspan<32>();

	Ed25519Point a;
	crypto_scalarmult_ed25519_base_noclamp(a, az_first);

	Ed25519Scalar nonce;
	crypto_core_ed25519_scalar_reduce(nonce, SHA512(az_second, m));

	Ed25519Point b;
	crypto_scalarmult_ed25519_base_noclamp(b, nonce);

	Ed25519Scalar hram;
	crypto_core_ed25519_scalar_reduce(hram, SHA512(b, a, m));

	Ed25519Scalar hram_az;
	crypto_core_ed25519_scalar_mul(hram_az, hram, az_first);

	Ed25519Scalar c;
	crypto_core_ed25519_scalar_add(c, hram_az, nonce);

	std::copy(c.begin(), c.end(), std::copy(b.begin(), b.end(), sig.begin()));
	return sig;
}

} // namespace Mysql

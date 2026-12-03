--!strict
--[[
	Merkle tree of the network log (RFC 6962 §2.1; verification as RFC 9162 §2.1.4; docs/06 §5) - what a client needs to
	check the join anchor of a link (docs/06 §7): leaf hashes, roots and consistency proofs. Same as
	`bridge_core::merkle` (test vectors `merkle`). Hashes are 32-byte strings; sizes stay far below 2^53 (exact numbers),
	halving uses math.floor (bit32 would cut to 32 bits).
]]

local Crypto = require("./Crypto")

local Merkle = {}

Merkle.MAX_TREE_SIZE = 4294967296
Merkle.MAX_PROOF_HASHES = 64

--- SHA-256(0x00 ‖ data).
function Merkle.leafHash(data: string): string
	return Crypto.sha256("\0" .. data)
end

--- SHA-256(0x01 ‖ left ‖ right).
function Merkle.nodeHash(left: string, right: string): string
	return Crypto.sha256("\1" .. left .. right)
end

function Merkle.emptyRoot(): string
	return Crypto.sha256("")
end

--- Merkle Tree Hash over leaf hashes, without recursion (complete subtrees merged on a stack, folded from the right).
function Merkle.root(leaves: { string }): string
	local heights: { number }, hashes: { string } = {}, {}
	for _, leaf in leaves do
		local height, value = 0, leaf
		while #heights > 0 and heights[#heights] == height do
			table.remove(heights)
			value = Merkle.nodeHash(table.remove(hashes) :: string, value)
			height += 1
		end
		table.insert(heights, height)
		table.insert(hashes, value)
	end
	if #hashes == 0 then
		return Merkle.emptyRoot()
	end
	local value = hashes[#hashes]
	for i = #hashes - 1, 1, -1 do
		value = Merkle.nodeHash(hashes[i], value)
	end
	return value
end

local function isWhole(x: any): boolean
	return type(x) == "number" and x == math.floor(x) and x >= 0 and x <= Merkle.MAX_TREE_SIZE
end

local function half(x: number): number
	return math.floor(x / 2)
end

--- The tree of size `m` with root `rootM` is a prefix of the tree of size `n` with root `rootN`. Never raises.
function Merkle.verifyConsistency(m: number, n: number, rootM: string, rootN: string, proof: { string }): boolean
	if not isWhole(m) or not isWhole(n) or m > n or #proof > Merkle.MAX_PROOF_HASHES then
		return false
	end
	if m == n then
		return #proof == 0 and rootM == rootN
	end
	if m == 0 then
		return #proof == 0 and rootM == Merkle.emptyRoot()
	end
	local power = 1
	while power < m do
		power *= 2
	end
	local path: { string } = {}
	if power == m then
		table.insert(path, rootM)
	end
	for _, hash in proof do
		table.insert(path, hash)
	end
	if #path == 0 then
		return false
	end
	local fnode, snode = m - 1, n - 1
	while fnode % 2 == 1 do
		fnode, snode = half(fnode), half(snode)
	end
	local firstRoot, secondRoot = path[1], path[1]
	for i = 2, #path do
		local value = path[i]
		if snode == 0 then
			return false
		end
		if fnode % 2 == 1 or fnode == snode then
			firstRoot = Merkle.nodeHash(value, firstRoot)
			secondRoot = Merkle.nodeHash(value, secondRoot)
			while fnode % 2 == 0 and fnode ~= 0 do
				fnode, snode = half(fnode), half(snode)
			end
		else
			secondRoot = Merkle.nodeHash(secondRoot, value)
		end
		fnode, snode = half(fnode), half(snode)
	end
	return firstRoot == rootM and secondRoot == rootN and snode == 0
end

return Merkle

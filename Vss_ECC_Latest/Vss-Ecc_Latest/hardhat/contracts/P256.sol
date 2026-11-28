// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @title Arithmétique P-256 (secp256r1) en coordonnées jacobiennes, pour vérifier Feldman et ECDSA dans un contrat.
/// @dev Un point est (x, y, z) avec x_affine = x / z^2 et y_affine = y / z^3 ; z == 0 représente l'infini.
///      Code pédagogique : non audité, non constant en temps (toutes les entrées sont publiques).
library P256 {
    uint256 internal constant P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF;
    uint256 internal constant N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551;
    uint256 internal constant B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B;
    uint256 internal constant GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296;
    uint256 internal constant GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5;

    error InvalidPoint();

    function modexp(uint256 b, uint256 e, uint256 m) internal view returns (uint256 r) {
        assembly {
            let ptr := mload(0x40)
            mstore(ptr, 0x20)
            mstore(add(ptr, 0x20), 0x20)
            mstore(add(ptr, 0x40), 0x20)
            mstore(add(ptr, 0x60), b)
            mstore(add(ptr, 0x80), e)
            mstore(add(ptr, 0xa0), m)
            if iszero(staticcall(gas(), 0x05, ptr, 0xc0, ptr, 0x20)) { revert(0, 0) }
            r := mload(ptr)
        }
    }

    /// @notice Décompresse le point de 33 octets lu dans `c` à partir de `off` ; refuse tout point hors courbe.
    ///         P-256 a un cofacteur 1 : tout point de la courbe (hors infini) est d'ordre N, aucun sous-groupe à tester.
    function decompress(bytes calldata c, uint256 off) internal view returns (uint256 x, uint256 y) {
        uint8 prefix = uint8(c[off]);
        if (prefix != 2 && prefix != 3) revert InvalidPoint();
        x = uint256(bytes32(c[off + 1:off + 33]));
        if (x >= P) revert InvalidPoint();
        uint256 rhs = addmod(addmod(mulmod(mulmod(x, x, P), x, P), P - mulmod(3, x, P), P), B, P);
        y = modexp(rhs, (P + 1) / 4, P); // P = 3 mod 4
        if (mulmod(y, y, P) != rhs) revert InvalidPoint();
        if ((y & 1) != (prefix & 1)) y = P - y;
    }

    function dbl(uint256 x, uint256 y, uint256 z) internal pure returns (uint256 x3, uint256 y3, uint256 z3) {
        if (z == 0) return (0, 0, 0);
        unchecked {
            uint256 delta = mulmod(z, z, P);
            uint256 gamma = mulmod(y, y, P);
            uint256 beta = mulmod(x, gamma, P);
            uint256 alpha = mulmod(3, mulmod(addmod(x, P - delta, P), addmod(x, delta, P), P), P);
            x3 = addmod(mulmod(alpha, alpha, P), P - mulmod(8, beta, P), P);
            uint256 yz = addmod(y, z, P);
            z3 = addmod(addmod(mulmod(yz, yz, P), P - gamma, P), P - delta, P);
            y3 = addmod(
                mulmod(alpha, addmod(mulmod(4, beta, P), P - x3, P), P),
                P - mulmod(8, mulmod(gamma, gamma, P), P),
                P
            );
        }
    }

    function add(uint256 x1, uint256 y1, uint256 z1, uint256 x2, uint256 y2, uint256 z2)
        internal
        pure
        returns (uint256 x3, uint256 y3, uint256 z3)
    {
        if (z1 == 0) return (x2, y2, z2);
        if (z2 == 0) return (x1, y1, z1);
        unchecked {
            uint256 z1z1 = mulmod(z1, z1, P);
            uint256 z2z2 = mulmod(z2, z2, P);
            uint256 u1 = mulmod(x1, z2z2, P);
            uint256 u2 = mulmod(x2, z1z1, P);
            uint256 s1 = mulmod(y1, mulmod(z2, z2z2, P), P);
            uint256 s2 = mulmod(y2, mulmod(z1, z1z1, P), P);
            if (u1 == u2) {
                if (s1 == s2) return dbl(x1, y1, z1);
                return (0, 0, 0);
            }
            uint256 h = addmod(u2, P - u1, P);
            uint256 i4 = mulmod(4, mulmod(h, h, P), P);
            uint256 j = mulmod(h, i4, P);
            uint256 r = mulmod(2, addmod(s2, P - s1, P), P);
            uint256 v = mulmod(u1, i4, P);
            x3 = addmod(addmod(mulmod(r, r, P), P - j, P), P - mulmod(2, v, P), P);
            y3 = addmod(mulmod(r, addmod(v, P - x3, P), P), P - mulmod(2, mulmod(s1, j, P), P), P);
            uint256 zz = addmod(z1, z2, P);
            z3 = mulmod(addmod(addmod(mulmod(zz, zz, P), P - z1z1, P), P - z2z2, P), h, P);
        }
    }

    /// @dev k * (x, y, z) par double-and-add, bits de poids fort en premier.
    function mul(uint256 k, uint256 x, uint256 y, uint256 z) internal pure returns (uint256 rx, uint256 ry, uint256 rz) {
        if (k == 0 || z == 0) return (0, 0, 0);
        uint256 bit = uint256(1) << 255;
        while (bit & k == 0) bit >>= 1;
        (rx, ry, rz) = (x, y, z);
        bit >>= 1;
        while (bit != 0) {
            (rx, ry, rz) = dbl(rx, ry, rz);
            if (k & bit != 0) (rx, ry, rz) = add(rx, ry, rz, x, y, z);
            bit >>= 1;
        }
    }

    /// @dev u1*G + u2*Q (astuce de Shamir : un seul passage de doublements).
    function mulAdd(uint256 u1, uint256 u2, uint256 qx, uint256 qy)
        internal
        pure
        returns (uint256 rx, uint256 ry, uint256 rz)
    {
        (uint256 sx, uint256 sy, uint256 sz) = add(GX, GY, 1, qx, qy, 1);
        for (uint256 i = 256; i > 0;) {
            unchecked { --i; }
            (rx, ry, rz) = dbl(rx, ry, rz);
            uint256 b = ((u1 >> i) & 1) | (((u2 >> i) & 1) << 1);
            if (b == 1) (rx, ry, rz) = add(rx, ry, rz, GX, GY, 1);
            else if (b == 2) (rx, ry, rz) = add(rx, ry, rz, qx, qy, 1);
            else if (b == 3) (rx, ry, rz) = add(rx, ry, rz, sx, sy, sz);
        }
    }

    function eq(uint256 x1, uint256 y1, uint256 z1, uint256 x2, uint256 y2, uint256 z2) internal pure returns (bool) {
        if (z1 == 0 || z2 == 0) return z1 == 0 && z2 == 0;
        uint256 z1z1 = mulmod(z1, z1, P);
        uint256 z2z2 = mulmod(z2, z2, P);
        return mulmod(x1, z2z2, P) == mulmod(x2, z1z1, P)
            && mulmod(y1, mulmod(z2, z2z2, P), P) == mulmod(y2, mulmod(z1, z1z1, P), P);
    }

    function affineX(uint256 x, uint256 z) internal view returns (uint256) {
        uint256 zi = modexp(z, P - 2, P);
        return mulmod(x, mulmod(zi, zi, P), P);
    }

    /// @notice Signature ECDSA P-256 sur `digest` (SHA-256 déjà calculé).
    function verifyEcdsa(uint256 qx, uint256 qy, bytes32 digest, uint256 r, uint256 s) internal view returns (bool) {
        if (r == 0 || r >= N || s == 0 || s >= N) return false;
        uint256 w = modexp(s, N - 2, N);
        uint256 u1 = mulmod(uint256(digest), w, N);
        uint256 u2 = mulmod(r, w, N);
        (uint256 x,, uint256 z) = mulAdd(u1, u2, qx, qy);
        if (z == 0) return false;
        return affineX(x, z) % N == r;
    }

    /// @notice Contrôle de Feldman : s*G == somme_j i^j * C_j (j = 0..t-1), engagements compressés dans `comms`.
    function verifyShare(uint256 i, uint256 s, bytes calldata comms, uint256 t) internal view returns (bool) {
        if (s >= N) return false;
        (uint256 cx, uint256 cy) = decompress(comms, 33 * (t - 1));
        (uint256 rx, uint256 ry, uint256 rz) = (cx, cy, 1);
        for (uint256 j = t - 1; j > 0;) {
            unchecked { --j; }
            (rx, ry, rz) = mul(i, rx, ry, rz);
            (cx, cy) = decompress(comms, 33 * j);
            (rx, ry, rz) = add(rx, ry, rz, cx, cy, 1);
        }
        (uint256 lx, uint256 ly, uint256 lz) = mul(s, GX, GY, 1);
        return eq(lx, ly, lz, rx, ry, rz);
    }
}

// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {P256} from "./P256.sol";

/// @title Registre public du protocole VSS (Shamir + Feldman sur P-256).
/// @notice Engagements publiés une fois, preuve de fraude avec disqualification automatique du dealer,
///         et billets d'authentification à usage unique signés par le dealer (mapping consumedHash).
/// @dev Jamais de secret ni de part valide sur la chaîne : la seule part publiée est celle d'un accusateur,
///      déjà prouvée invalide. Code pédagogique, non audité.
contract CommitmentRegistry {
    struct Session {
        address dealer;
        uint16 t;                 // seuil k
        uint16 n;                 // nombre de participants
        bool disqualified;
        uint64 complaintDeadline; // numéro de bloc limite pour les accusations
        bytes32 commitHash;       // keccak256(commitments)
    }

    /// @dev Billet : jeton à usage unique signé par le dealer pour (session, titulaire = msg.sender, nonce, expiration).
    struct Ticket {
        bytes32 nonce;
        uint64 expiry;            // dernier bloc où le billet est accepté
        uint8 v;
        bytes32 r;
        bytes32 s;
    }

    mapping(bytes32 => Session) public sessions;
    /// @notice Hachages des billets déjà consommés. Un billet n'est jamais stocké en clair, et jamais deux fois utilisable.
    mapping(bytes32 => bool) public consumedHash;

    event Dealt(bytes32 indexed sid, address indexed dealer, uint16 t, uint16 n, bytes32 commitHash, bytes commitments);
    event Complaint(bytes32 indexed sid, address indexed from, uint16 index, bytes32 reasonHash);
    event Disqualified(bytes32 indexed sid, address indexed dealer, uint16 index, bytes32 reason);
    event Authentication(bytes32 indexed sid, address indexed actor, bytes32 challenge, uint256 r, uint256 s, bool accepted);
    event TicketConsumed(bytes32 indexed sid, address indexed holder, bytes32 ticketHash);
    event Action(bytes32 indexed sid, address indexed actor, uint8 action, bytes32 digest);

    error BadParams();
    error BadCommitments();
    error UnknownSession();
    error WindowClosed();
    error AlreadyDisqualified();
    error NotDisqualifiable();
    error BadDealerSignature();
    error TicketExpired();
    error BadTicketSignature();
    error TicketAlreadyUsed();

    /// @param commitments k points P-256 compressés (33 octets) : C_0 = Q, C_1, ..., C_{k-1}.
    function deal(bytes32 sid, uint16 t, uint16 n, uint64 windowBlocks, bytes calldata commitments) external {
        // contrainte de l'encadrante : on REJETTE tout (k, n) tel que (n - 1) mod (k - 1) == 0 (reste non nul exigé).
        // Conséquence : k = 2 est toujours rejeté ((n - 1) mod 1 = 0), de même que k = n.
        if (t < 2 || t > n || (n - 1) % (t - 1) == 0) revert BadParams();
        if (commitments.length != uint256(t) * 33) revert BadCommitments();
        if (sessions[sid].dealer != address(0)) revert BadParams();
        for (uint256 j = 0; j < t; ++j) {
            P256.decompress(commitments, 33 * j); // refuse tout point hors courbe (revert InvalidPoint)
        }
        bytes32 h = keccak256(commitments);
        sessions[sid] = Session(msg.sender, t, n, false, uint64(block.number) + windowBlocks, h);
        emit Dealt(sid, msg.sender, t, n, h, commitments);
    }

    function complain(bytes32 sid, uint16 index, bytes32 reasonHash) external {
        Session storage s = _open(sid);
        if (index == 0 || index > s.n) revert BadParams();
        emit Complaint(sid, msg.sender, index, reasonHash);
    }

    /// @notice Preuve de fraude : le dealer a signé (sid, index, share, commitHash) et la part viole Feldman.
    function accuse(
        bytes32 sid, uint16 index, uint256 share, bytes calldata commitments,
        uint8 v, bytes32 r, bytes32 sg
    ) external {
        Session storage s = _open(sid);
        if (index == 0 || index > s.n) revert BadParams();
        if (keccak256(commitments) != s.commitHash) revert BadCommitments();
        _checkDealerSig(s, sid, index, share, s.commitHash, v, r, sg);
        if (P256.verifyShare(index, share, commitments, s.t)) revert NotDisqualifiable();
        s.disqualified = true;
        emit Disqualified(sid, s.dealer, index, "invalid_share");
    }

    /// @notice Preuve d'équivocation : le dealer a signé pour ce participant d'autres engagements que ceux publiés.
    function accuseEquivocation(
        bytes32 sid, uint16 index, uint256 share, bytes32 receivedHash,
        uint8 v, bytes32 r, bytes32 sg
    ) external {
        Session storage s = _open(sid);
        if (index == 0 || index > s.n) revert BadParams();
        if (receivedHash == s.commitHash) revert NotDisqualifiable();
        _checkDealerSig(s, sid, index, share, receivedHash, v, r, sg);
        s.disqualified = true;
        emit Disqualified(sid, s.dealer, index, "equivocation");
    }

    /// @notice Authentification avec un billet à usage unique : le billet est consommé (hachage stocké dans
    ///         consumedHash), puis la signature ECDSA P-256 du défi est vérifiée avec Q = C_0. Le billet est
    ///         dépensé même si la signature est refusée : une tentative par billet.
    function authenticate(
        bytes32 sid, bytes32 challenge, uint256 r, uint256 sg, bytes calldata commitments, Ticket calldata ticket
    ) external {
        Session storage s = sessions[sid];
        if (s.dealer == address(0)) revert UnknownSession();
        if (s.disqualified) revert AlreadyDisqualified();
        if (keccak256(commitments) != s.commitHash) revert BadCommitments();
        _consume(s, sid, ticket);
        (uint256 qx, uint256 qy) = P256.decompress(commitments, 0);
        bool ok = P256.verifyEcdsa(qx, qy, sha256(abi.encodePacked(challenge)), r, sg);
        emit Authentication(sid, msg.sender, challenge, r, sg, ok);
    }

    function record(bytes32 sid, uint8 action, bytes32 digest) external {
        if (sessions[sid].dealer == address(0)) revert UnknownSession();
        emit Action(sid, msg.sender, action, digest);
    }

    // ------------------------------------------------------------------ billets
    function ticketDigest(bytes32 sid, address holder, bytes32 nonce, uint64 expiry) public view returns (bytes32) {
        return keccak256(abi.encodePacked("VSS-TICKET-v1", address(this), sid, holder, nonce, expiry));
    }

    /// @notice Identifiant stocké dans consumedHash : dépend de la session, du titulaire et du nonce.
    function ticketHash(bytes32 sid, address holder, bytes32 nonce) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(sid, holder, nonce));
    }

    function _consume(Session storage s, bytes32 sid, Ticket calldata t) private {
        if (block.number > t.expiry) revert TicketExpired();
        // le titulaire est msg.sender : un billet intercepté ne sert à personne d'autre
        address signer = ecrecover(ticketDigest(sid, msg.sender, t.nonce, t.expiry), t.v, t.r, t.s);
        if (signer == address(0) || signer != s.dealer) revert BadTicketSignature();
        bytes32 h = ticketHash(sid, msg.sender, t.nonce);
        if (consumedHash[h]) revert TicketAlreadyUsed();
        consumedHash[h] = true;
        emit TicketConsumed(sid, msg.sender, h);
    }

    // ------------------------------------------------------------------ interne
    function _open(bytes32 sid) private view returns (Session storage s) {
        s = sessions[sid];
        if (s.dealer == address(0)) revert UnknownSession();
        if (s.disqualified) revert AlreadyDisqualified();
        if (block.number > s.complaintDeadline) revert WindowClosed();
    }

    function shareDigest(bytes32 sid, uint16 index, uint256 share, bytes32 commitHash) public view returns (bytes32) {
        return keccak256(abi.encodePacked("VSS-SHARE-v1", address(this), sid, index, share, commitHash));
    }

    function _checkDealerSig(
        Session storage s, bytes32 sid, uint16 index, uint256 share, bytes32 commitHash,
        uint8 v, bytes32 r, bytes32 sg
    ) private view {
        address signer = ecrecover(shareDigest(sid, index, share, commitHash), v, r, sg);
        if (signer == address(0) || signer != s.dealer) revert BadDealerSignature();
    }
}

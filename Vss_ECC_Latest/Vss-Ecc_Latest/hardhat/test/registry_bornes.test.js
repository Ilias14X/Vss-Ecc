// Tests complémentaires du contrat CommitmentRegistry : cas limites et appels hors séquence.
const { expect } = require("chai");
const { ethers } = require("hardhat");
const V = require("./vectors.json");

const S = V.sessions["3,6"];
const sid = (s) => ethers.id(s);
const big = (h) => BigInt(h);

async function reverts(promise, name) {
  try { await promise; } catch (e) {
    const text = [e.shortMessage, e.message, e.data, e.revert && e.revert.name].join(" ");
    const sel = ethers.id(name + "()").slice(0, 10);
    expect(text.includes(name) || text.includes(sel), `attendu ${name}, reçu : ${text}`).to.equal(true);
    return;
  }
  expect.fail("la transaction aurait dû échouer");
}

describe("CommitmentRegistry : cas limites", () => {
  let reg, dealer, alice;
  beforeEach(async () => {
    const F = await ethers.getContractFactory("CommitmentRegistry");
    reg = await F.deploy(); await reg.waitForDeployment();
    const [funder, a] = await ethers.getSigners();
    dealer = ethers.Wallet.createRandom().connect(ethers.provider);
    await (await funder.sendTransaction({ to: dealer.address, value: ethers.parseEther("10") })).wait();
    alice = a;
  });
  const asDealer = () => reg.connect(dealer);
  async function deal(name, window = 100) {
    const id = sid(name);
    await (await asDealer().deal(id, S.t, S.n, window, S.commitments)).wait();
    return id;
  }
  async function accuse(id, index = 2) {
    const hash = (await reg.sessions(id)).commitHash;
    const bad = big(S.shares[String(index)]) + 1n;
    const sg = dealer.signingKey.sign(await reg.shareDigest(id, index, bad, hash));
    return reg.accuse(id, index, bad, S.commitments, sg.v, sg.r, sg.s);
  }

  it("une session ne peut pas être créée deux fois avec le même identifiant", async () => {
    await deal("dup");
    await reverts(asDealer().deal(sid("dup"), S.t, S.n, 100, S.commitments), "BadParams");
  });

  it("engagements de longueur incorrecte : refusés (trop courts ou trop longs)", async () => {
    const short = S.commitments.slice(0, S.commitments.length - 66);          // un engagement de moins (33 octets)
    await reverts(asDealer().deal(sid("court"), S.t, S.n, 100, short), "BadCommitments");
    await reverts(asDealer().deal(sid("long"), S.t, S.n, 100, S.commitments + S.commitments.slice(2, 68)), "BadCommitments");
  });

  it("appels sur une session inconnue : refusés", async () => {
    const id = sid("inconnue");
    await reverts(reg.connect(alice).complain(id, 1, ethers.id("x")), "UnknownSession");
    await reverts(reg.connect(alice).record(id, 1, ethers.id("x")), "UnknownSession");
    await reverts(accuse(id), "UnknownSession");
  });

  it("plainte avec un indice hors bornes (0 ou n+1) : refusée", async () => {
    const id = await deal("indices");
    await reverts(reg.connect(alice).complain(id, 0, ethers.id("x")), "BadParams");
    await reverts(reg.connect(alice).complain(id, S.n + 1, ethers.id("x")), "BadParams");
    await reverts(reg.accuse(id, 0, 1n, S.commitments, 27, ethers.ZeroHash, ethers.ZeroHash), "BadParams");
  });

  it("une accusation répétée est refusée une fois le dealer disqualifié", async () => {
    const id = await deal("double");
    await (await accuse(id)).wait();
    await reverts(accuse(id), "AlreadyDisqualified");
    await reverts(reg.connect(alice).complain(id, 2, ethers.id("x")), "AlreadyDisqualified");
  });

  it("authentification avec d'autres engagements que ceux publiés : refusée", async () => {
    const id = await deal("autres");
    const other = S.commitments.slice(0, 4) + "00" + S.commitments.slice(6);   // un octet modifié
    const expiry = (await ethers.provider.getBlockNumber()) + 50;
    const nonce = ethers.hexlify(ethers.randomBytes(32));
    const sg = dealer.signingKey.sign(await reg.ticketDigest(id, alice.address, nonce, expiry));
    await reverts(reg.connect(alice).authenticate(id, S.challenge, big(S.r), big(S.s), other,
      { nonce, expiry, v: sg.v, r: sg.r, s: sg.s }), "BadCommitments");
  });

  it("équivocation avec l'empreinte déjà publiée : refusée (rien à prouver)", async () => {
    const id = await deal("memehash");
    const hash = (await reg.sessions(id)).commitHash;
    const sg = dealer.signingKey.sign(await reg.shareDigest(id, 4, big(S.shares["4"]), hash));
    await reverts(reg.accuseEquivocation(id, 4, big(S.shares["4"]), hash, sg.v, sg.r, sg.s), "NotDisqualifiable");
    expect((await reg.sessions(id)).disqualified).to.equal(false);
  });
});

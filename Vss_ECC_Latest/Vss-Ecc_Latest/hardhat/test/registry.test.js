// Tests du contrat CommitmentRegistry : paramètres, preuve de fraude, billets à usage unique, traçabilité.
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

const events = (rc, reg, name) => rc.logs.map((l) => { try { return reg.interface.parseLog(l); } catch { return null; } })
  .filter((e) => e && e.name === name);

describe("CommitmentRegistry", () => {
  let reg, dealer, alice, bob;
  beforeEach(async () => {
    const F = await ethers.getContractFactory("CommitmentRegistry");
    reg = await F.deploy(); await reg.waitForDeployment();
    const [funder, a, b] = await ethers.getSigners();
    dealer = ethers.Wallet.createRandom().connect(ethers.provider);
    await (await funder.sendTransaction({ to: dealer.address, value: ethers.parseEther("10") })).wait();
    alice = a; bob = b;
  });

  const asDealer = () => reg.connect(dealer);
  async function deal(name, window = 100) {
    const id = sid(name);
    await (await asDealer().deal(id, S.t, S.n, window, S.commitments)).wait();
    return id;
  }
  async function ticketFor(id, holder, nonce = ethers.hexlify(ethers.randomBytes(32)), validBlocks = 50, signer = dealer) {
    const expiry = (await ethers.provider.getBlockNumber()) + validBlocks;
    const digest = await reg.ticketDigest(id, holder.address, nonce, expiry);
    const sg = signer.signingKey.sign(digest);
    return { nonce, expiry, v: sg.v, r: sg.r, s: sg.s };
  }
  const auth = (c, id, t, sBump = 0n) => c.authenticate(id, S.challenge, big(S.r), big(S.s) + sBump, S.commitments, t);

  it("rejette tout couple avec (n-1) mod (k-1) = 0 : (3,5), (5,9), (11,21), (2,7), (4,4)", async () => {
    for (const [k, n] of [[3, 5], [5, 9], [11, 21], [2, 7], [4, 4]]) {
      await reverts(asDealer().deal(sid(`bad${k}`), k, n, 50, "0x" + "02".repeat(33 * k)), "BadParams");
    }
  });

  it("accepte un couple dont le reste (n-1) mod (k-1) est non nul : (3,6)", async () => {
    await deal("ok");
    expect((await reg.sessions(sid("ok"))).t).to.equal(3n);
  });

  it("refuse un engagement hors courbe", async () => {
    const p = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFFn;
    const b = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604Bn;
    const pw = (a, e) => { let r = 1n; a %= p; while (e > 0n) { if (e & 1n) r = (r * a) % p; a = (a * a) % p; e >>= 1n; } return r; };
    let x = 1n;
    while (pw((x * x * x - 3n * x + b + p) % p, (p - 1n) / 2n) === 1n) x++;
    const bad = "0x02" + x.toString(16).padStart(64, "0") + S.commitments.slice(2 + 66);
    await reverts(asDealer().deal(sid("off"), S.t, S.n, 50, bad), "InvalidPoint");
  });

  it("Cas 1 nominal : billet consommé, signature ECDSA vérifiée par le contrat", async () => {
    const id = await deal("nominal");
    const t = await ticketFor(id, alice);
    const rc = await (await auth(reg.connect(alice), id, t)).wait();
    expect(events(rc, reg, "Authentication")[0].args.accepted).to.equal(true);
    const h = await reg.ticketHash(id, alice.address, t.nonce);
    expect(await reg.consumedHash(h)).to.equal(true);
    expect(events(rc, reg, "TicketConsumed")[0].args.ticketHash).to.equal(h);
  });

  it("billet à usage unique : le second usage est refusé", async () => {
    const id = await deal("once");
    const t = await ticketFor(id, alice);
    await (await auth(reg.connect(alice), id, t)).wait();
    await reverts(auth(reg.connect(alice), id, t), "TicketAlreadyUsed");
  });

  it("billet lié au titulaire : un autre compte ne peut pas l'utiliser", async () => {
    const id = await deal("holder");
    const t = await ticketFor(id, alice);
    await reverts(auth(reg.connect(bob), id, t), "BadTicketSignature");
    expect(await reg.consumedHash(await reg.ticketHash(id, alice.address, t.nonce))).to.equal(false);
    await (await auth(reg.connect(alice), id, t)).wait();   // le titulaire peut toujours l'utiliser
  });

  it("billet non signé par le dealer, expiré ou lié à une autre session : refusé", async () => {
    const id = await deal("badticket");
    const stranger = ethers.Wallet.createRandom();
    await reverts(auth(reg.connect(alice), id, await ticketFor(id, alice, undefined, 50, stranger)), "BadTicketSignature");
    const t = await ticketFor(id, alice, undefined, 1);
    for (let i = 0; i < 3; i++) await ethers.provider.send("evm_mine", []);
    await reverts(auth(reg.connect(alice), id, t), "TicketExpired");
    const id2 = await deal("otherSession");
    await reverts(auth(reg.connect(alice), id2, await ticketFor(id, alice)), "BadTicketSignature");
  });

  it("billet dépensé même si la signature d'authentification est refusée (une tentative par billet)", async () => {
    const id = await deal("burn");
    const t = await ticketFor(id, alice);
    const rc = await (await auth(reg.connect(alice), id, t, 1n)).wait();
    expect(events(rc, reg, "Authentication")[0].args.accepted).to.equal(false);
    await reverts(auth(reg.connect(alice), id, t), "TicketAlreadyUsed");
  });

  it("Cas 4 dealer malveillant : preuve de fraude, disqualification automatique", async () => {
    const id = await deal("fraud");
    const hash = (await reg.sessions(id)).commitHash;
    const bad = big(S.shares["2"]) + 1n;
    const sg = dealer.signingKey.sign(await reg.shareDigest(id, 2, bad, hash));
    const rc = await (await reg.connect(bob).accuse(id, 2, bad, S.commitments, sg.v, sg.r, sg.s)).wait();
    expect(ethers.decodeBytes32String(events(rc, reg, "Disqualified")[0].args.reason)).to.equal("invalid_share");
    expect((await reg.sessions(id)).disqualified).to.equal(true);
    await reverts(auth(reg.connect(alice), id, await ticketFor(id, alice)), "AlreadyDisqualified");
  });

  it("fausse accusation (part valide) et accusation sans signature du dealer : refusées", async () => {
    const id = await deal("false");
    const hash = (await reg.sessions(id)).commitHash;
    const good = big(S.shares["3"]);
    const sg = dealer.signingKey.sign(await reg.shareDigest(id, 3, good, hash));
    await reverts(reg.accuse(id, 3, good, S.commitments, sg.v, sg.r, sg.s), "NotDisqualifiable");
    const bad = good + 1n;
    const fake = ethers.Wallet.createRandom().signingKey.sign(await reg.shareDigest(id, 3, bad, hash));
    await reverts(reg.accuse(id, 3, bad, S.commitments, fake.v, fake.r, fake.s), "BadDealerSignature");
    expect((await reg.sessions(id)).disqualified).to.equal(false);
  });

  it("équivocation : engagements signés différents de ceux publiés", async () => {
    const id = await deal("equiv");
    const other = ethers.id("autres engagements");
    const sg = dealer.signingKey.sign(await reg.shareDigest(id, 4, big(S.shares["4"]), other));
    const rc = await (await reg.accuseEquivocation(id, 4, big(S.shares["4"]), other, sg.v, sg.r, sg.s)).wait();
    expect(ethers.decodeBytes32String(events(rc, reg, "Disqualified")[0].args.reason)).to.equal("equivocation");
  });

  it("fenêtre d'accusation mesurée en blocs", async () => {
    const id = await deal("window", 2);
    const hash = (await reg.sessions(id)).commitHash;
    for (let i = 0; i < 4; i++) await ethers.provider.send("evm_mine", []);
    const bad = big(S.shares["2"]) + 1n;
    const sg = dealer.signingKey.sign(await reg.shareDigest(id, 2, bad, hash));
    await reverts(reg.accuse(id, 2, bad, S.commitments, sg.v, sg.r, sg.s), "WindowClosed");
  });

  it("Cas 5 traçabilité : chaque phase laisse un événement, dans l'ordre", async () => {
    const id = await deal("trace");
    const hash = (await reg.sessions(id)).commitHash;
    await (await reg.connect(alice).record(id, 1, ethers.id("VERIFY_OK:1"))).wait();
    await (await auth(reg.connect(alice), id, await ticketFor(id, alice))).wait();
    await (await reg.connect(bob).complain(id, 2, ethers.id("invalid_share"))).wait();
    const bad = big(S.shares["2"]) + 1n;
    const sg = dealer.signingKey.sign(await reg.shareDigest(id, 2, bad, hash));
    await (await reg.accuse(id, 2, bad, S.commitments, sg.v, sg.r, sg.s)).wait();
    const order = [];
    for (const name of ["Dealt", "Action", "TicketConsumed", "Authentication", "Complaint", "Disqualified"]) {
      const evs = await reg.queryFilter(reg.filters[name](id));
      expect(evs.length, name).to.equal(1);
      order.push([evs[0].blockNumber, evs[0].index ?? evs[0].logIndex, name]);
    }
    order.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    expect(order.map((o) => o[2])).to.deep.equal(["Dealt", "Action", "TicketConsumed", "Authentication", "Complaint", "Disqualified"]);
    expect((await reg.queryFilter(reg.filters.Dealt(id)))[0].args.commitments).to.equal(S.commitments);
  });
});

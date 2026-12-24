// Coût en gaz par transaction (réseau Hardhat local), billet inclus.
const { ethers } = require("hardhat");
const V = require("../test/vectors.json");
(async () => {
  const [funder, alice] = await ethers.getSigners();
  const reg = await (await ethers.getContractFactory("CommitmentRegistry")).deploy();
  const dep = await reg.deploymentTransaction().wait();
  const dealer = ethers.Wallet.createRandom().connect(ethers.provider);
  await (await funder.sendTransaction({ to: dealer.address, value: ethers.parseEther("10") })).wait();
  console.log("deploy", Number(dep.gasUsed));
  for (const [key, S] of Object.entries(V.sessions)) {
    const id = ethers.id("gas" + key);
    const d = await (await reg.connect(dealer).deal(id, S.t, S.n, 1000, S.commitments)).wait();
    const nonce = ethers.hexlify(ethers.randomBytes(32));
    const expiry = (await ethers.provider.getBlockNumber()) + 100;
    const sg = dealer.signingKey.sign(await reg.ticketDigest(id, alice.address, nonce, expiry));
    const a = await (await reg.connect(alice).authenticate(id, S.challenge, BigInt(S.r), BigInt(S.s), S.commitments,
      { nonce, expiry, v: sg.v, r: sg.r, s: sg.s })).wait();
    const hash = (await reg.sessions(id)).commitHash;
    const bad = BigInt(S.shares["2"]) + 1n;
    const ps = dealer.signingKey.sign(await reg.shareDigest(id, 2, bad, hash));
    const f = await (await reg.connect(alice).accuse(id, 2, bad, S.commitments, ps.v, ps.r, ps.s)).wait();
    // équivocation, plainte et enregistrement d'action sur des sessions séparées (accuse a disqualifié la première)
    const id2 = ethers.id("gas-eq" + key);
    await (await reg.connect(dealer).deal(id2, S.t, S.n, 1000, S.commitments)).wait();
    const other = ethers.id("autres engagements");
    const es = dealer.signingKey.sign(await reg.shareDigest(id2, 4, BigInt(S.shares["4"]), other));
    const e = await (await reg.accuseEquivocation(id2, 4, BigInt(S.shares["4"]), other, es.v, es.r, es.s)).wait();
    const id3 = ethers.id("gas-pl" + key);
    await (await reg.connect(dealer).deal(id3, S.t, S.n, 1000, S.commitments)).wait();
    const c = await (await reg.connect(alice).complain(id3, 2, ethers.id("invalid_share"))).wait();
    const r = await (await reg.connect(alice).record(id3, 1, ethers.id("VERIFY_OK:1"))).wait();
    console.log(`(${S.t},${S.n}) deal ${d.gasUsed} | authenticate+billet ${a.gasUsed} | accuse ${f.gasUsed} | ` +
      `accuseEquivocation ${e.gasUsed} | complain ${c.gasUsed} | record ${r.gasUsed}`);
  }
})();

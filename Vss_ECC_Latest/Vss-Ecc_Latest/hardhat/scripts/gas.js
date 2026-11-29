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
    console.log(`(${S.t},${S.n}) deal ${d.gasUsed} | authenticate+billet ${a.gasUsed} | accuse ${f.gasUsed}`);
  }
})();

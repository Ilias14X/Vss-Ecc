require("@nomicfoundation/hardhat-ethers");
const { subtask } = require("hardhat/config");
const { TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD } = require("hardhat/builtin-tasks/task-names");

// Compilateur solcjs local (paquet npm) : évite de télécharger le binaire solc (réseau restreint).
// Sur une machine avec un accès normal, ce bloc peut être supprimé : Hardhat télécharge solc seul.
subtask(TASK_COMPILE_SOLIDITY_GET_SOLC_BUILD, async (args, hre, runSuper) => {
  if (args.solcVersion === "0.8.28") {
    return { compilerPath: require.resolve("solc/soljson.js"), isSolcJs: true, version: "0.8.28",
             longVersion: "0.8.28+commit.7893614a.Emscripten.clang" };
  }
  return runSuper();
});

module.exports = {
  solidity: { version: "0.8.28", settings: { optimizer: { enabled: true, runs: 200 }, viaIR: true } },
  networks: { hardhat: { blockGasLimit: 60_000_000 } },
  mocha: { timeout: 600000 },
};

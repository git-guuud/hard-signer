import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { existsSync } from "node:fs";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");
const configDir = join(root, ".stellar");
const wasm = join(root, "target/wasm32v1-none/release/hard_signer.wasm");
const token = "CDLZFC3SYJYDZT7K67VZ75HPJVIEUVNIXF47ZG2FB2RMQQVU2HHGCYSC";
const fundAmount = "20000000";
const payAmount = "10000000";
const localStellar = join(homedir(), ".local/bin/stellar");
const stellar = process.env.STELLAR ?? (existsSync(localStellar) ? localStellar : "stellar");

await mkdir(configDir, { recursive: true });

function run(args) {
  return new Promise((resolve, reject) => {
    const child = spawn(stellar, args, { cwd: root });
    let out = "";
    let err = "";
    child.stdout.on("data", (chunk) => {
      out += chunk;
    });
    child.stderr.on("data", (chunk) => {
      err += chunk;
    });
    child.on("close", (code) => {
      if (code === 0) resolve(out.trim());
      else reject(new Error(err || out || `stellar exited ${code}`));
    });
  });
}

const base = ["--config-dir", configDir, "--network", "testnet", "-q"];

async function deployer() {
  const address = await run(["keys", "address", "deployer", ...base]).catch(() => "");
  if (address.startsWith("G")) return address;
  await run(["keys", "generate", "deployer", "--fund", "--overwrite", ...base]);
  return run(["keys", "address", "deployer", ...base]);
}

function hex(bytes) {
  return Buffer.from(bytes).toString("hex");
}

function readBody(request) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    request.on("data", (chunk) => chunks.push(chunk));
    request.on("end", () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString() || "{}"));
      } catch (error) {
        reject(error);
      }
    });
  });
}

let contractId = "";

const server = createServer(async (request, response) => {
  try {
    if (request.method === "GET" && request.url === "/") {
      const html = await readFile(join(root, "web/index.html"));
      response.writeHead(200, { "content-type": "text/html; charset=utf-8" });
      response.end(html);
      return;
    }
    if (request.method === "GET" && request.url === "/state") {
      if (!contractId) throw new Error("Create the account first.");
      const source = await deployer();
      const nonceText = await run([
        "contract", "invoke",
        "--id", contractId,
        "--source-account", "deployer",
        "--send", "no",
        ...base,
        "--", "nonce",
      ]);
      const nonce = nonceText.trim().split("\n").pop().replaceAll("\"", "");
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({
        contractId,
        nonce,
        amount: payAmount,
        token,
        to: source,
      }));
      return;
    }
    if (request.method === "POST" && request.url === "/enroll") {
      const body = await readBody(request);
      const source = await deployer();
      const client = hex(Buffer.from(body.clientDataJSON, "base64"));
      const attestation = hex(Buffer.from(body.attestationObject, "base64"));
      contractId = await run([
        "contract", "deploy",
        "--wasm", wasm,
        "--source-account", "deployer",
        ...base,
        "--",
        "--client_data_json", client,
        "--attestation_object", attestation,
      ]);
      contractId = contractId
        .split("\n")
        .map((line) => line.trim())
        .filter((line) => line.startsWith("C"))
        .pop();
      if (!contractId) throw new Error("Deploy did not return a contract id.");
      const fund = await run([
        "contract", "invoke",
        "--id", token,
        "--source-account", "deployer",
        "--send", "yes",
        ...base,
        "--", "transfer",
        "--from", source,
        "--to", contractId,
        "--amount", fundAmount,
      ]);
      await writeFile(join(root, "testnet.txt"), `contract ${contractId}\nfund ${fund}\n`);
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ contractId, deployer: source }));
      return;
    }
    if (request.method === "POST" && request.url === "/pay") {
      const body = await readBody(request);
      const source = await deployer();
      const hash = await run([
        "contract", "invoke",
        "--id", contractId,
        "--source-account", "deployer",
        "--send", "yes",
        ...base,
        "--", "pay",
        "--token", token,
        "--to", source,
        "--amount", payAmount,
        "--authenticator_data", hex(Buffer.from(body.authenticatorData, "base64")),
        "--client_data_json", hex(Buffer.from(body.clientDataJSON, "base64")),
        "--signature", hex(Buffer.from(body.signature, "base64")),
      ]);
      const text = await readFile(join(root, "testnet.txt"), "utf8").catch(() => "");
      await writeFile(join(root, "testnet.txt"), `${text}payment ${hash.trim()}\n`);
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ hash: hash.trim() }));
      return;
    }
    response.writeHead(404);
    response.end("not found");
  } catch (error) {
    response.writeHead(400, { "content-type": "text/plain; charset=utf-8" });
    response.end(String(error.message ?? error));
  }
});

server.listen(8787, "127.0.0.1", () => {
  console.log("Open http://localhost:8787");
});

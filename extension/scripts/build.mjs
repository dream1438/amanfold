// Bundle the extension for Chrome and every other Chromium-based browser
// (Edge, Brave, Opera, Vivaldi, Arc: dist/chrome), Firefox (dist/firefox) and
// Safari (dist/safari, turned into an Xcode project by scripts/safari.sh),
// and zip each for the stores.
//
//   node scripts/build.mjs [--server https://api.example.com]
//
// The default server is http://127.0.0.1:8080 (a local amanfold-server).
import { build } from "esbuild";
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import path from "node:path";

const here = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const pkg = JSON.parse(readFileSync(path.join(here, "package.json"), "utf8"));
const arg = (name, dflt) => {
  const i = process.argv.indexOf(name);
  return i > 0 ? process.argv[i + 1] : dflt;
};
const server = arg("--server", "http://127.0.0.1:8080");
const zip = process.argv.includes("--zip");
// Test builds only: the popup may be opened as a tab on a named page
// (?tab=, ?tabUrl=), which the end-to-end tests drive. Never in a release.
const testBuild = process.argv.includes("--test");
if (zip && testBuild) {
  console.error("--test builds must not be zipped for release.");
  process.exit(1);
}

if (!existsSync(path.join(here, "pkg/amanfold_wasm_bg.wasm"))) {
  console.error("pkg/ is missing: run `npm run wasm` first.");
  process.exit(1);
}

const manifest = (target) => {
  const m = {
    manifest_version: 3,
    name: "__MSG_extName__",
    description: "__MSG_extDescription__",
    default_locale: "en",
    version: pkg.version,
    icons: { 16: "icons/16.png", 32: "icons/32.png", 48: "icons/48.png", 128: "icons/128.png" },
    action: {
      default_popup: "popup.html",
      default_title: "Amanfold",
      default_icon: { 16: "icons/16.png", 32: "icons/32.png" },
    },
    // unlimitedStorage: the encrypted copy of a large imported vault can pass
    // the 10 MB that extensions get by default. It shows no warning.
    permissions: ["storage", "unlimitedStorage", "alarms", "webNavigation", "clipboardWrite"],
    host_permissions: ["http://*/*", "https://*/*"],
    content_scripts: [
      {
        matches: ["http://*/*", "https://*/*"],
        js: ["content.js"],
        all_frames: true,
        run_at: "document_idle",
      },
    ],
    commands: {
      "fill-login": {
        suggested_key: { default: "Ctrl+Shift+L", mac: "Command+Shift+L" },
        description: "__MSG_cmdFill__",
      },
    },
    content_security_policy: {
      extension_pages: "script-src 'self' 'wasm-unsafe-eval'; object-src 'none'; base-uri 'none'",
    },
  };
  if (target === "chrome") {
    m.background = { service_worker: "background.js" };
    // To empty the clipboard after a copy (the service worker has no DOM).
    m.permissions.push("offscreen");
    m.minimum_chrome_version = "116";
    m.version_name = `${pkg.version} beta`;
  } else if (target === "safari") {
    // Safari (macOS and iOS): a non-persistent background page, wrapped in a
    // native app by Xcode (see scripts/safari.sh).
    m.background = { scripts: ["background.js"], persistent: false };
    m.browser_specific_settings = { safari: { strict_min_version: "17.0" } };
  } else {
    m.background = { scripts: ["background.js"] };
    m.browser_specific_settings = {
      gecko: {
        id: "extension@amanfold.com",
        strict_min_version: "128.0",
        // The email address and the (encrypted) vault are sent to our server.
        data_collection_permissions: { required: ["personallyIdentifyingInfo", "authenticationInfo", "financialAndPaymentInfo"] },
      },
    };
  }
  return m;
};

for (const target of ["chrome", "firefox", "safari"]) {
  const out = path.join(here, "dist", target);
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  await build({
    entryPoints: {
      background: path.join(here, "src/background/index.ts"),
      content: path.join(here, "src/content/index.ts"),
      popup: path.join(here, "src/popup/popup.ts"),
      offscreen: path.join(here, "src/offscreen/offscreen.ts"),
    },
    outdir: out,
    bundle: true,
    format: "iife",
    target: { chrome: "chrome116", firefox: "firefox128", safari: "safari17" }[target],
    minify: false,
    sourcemap: false,
    legalComments: "none",
    logLevel: "warning",
    define: {
      __AMANFOLD_SERVER__: JSON.stringify(server),
      __AMANFOLD_VERSION__: JSON.stringify(pkg.version),
      __AMANFOLD_TARGET__: JSON.stringify(target),
      __AMANFOLD_TEST__: JSON.stringify(testBuild),
      "import.meta.url": '""',
    },
  });
  cpSync(path.join(here, "src/popup/popup.html"), path.join(out, "popup.html"));
  cpSync(path.join(here, "src/popup/popup.css"), path.join(out, "popup.css"));
  cpSync(path.join(here, "src/offscreen/offscreen.html"), path.join(out, "offscreen.html"));
  cpSync(path.join(here, "static"), out, { recursive: true });
  // Brand typefaces (SIL OFL), shared with the website so there is one copy.
  cpSync(path.join(here, "../website/fonts"), path.join(out, "fonts"), { recursive: true });
  cpSync(path.join(here, "pkg/amanfold_wasm_bg.wasm"), path.join(out, "core.wasm"));
  cpSync(path.join(here, "../LICENSE"), path.join(out, "LICENSE"));
  writeFileSync(path.join(out, "manifest.json"), JSON.stringify(manifest(target), null, 2) + "\n");
  if (zip) {
    const file = path.join(here, "dist", `amanfold-${target}-${pkg.version}.zip`);
    rmSync(file, { force: true });
    execFileSync("zip", ["-qr", "-X", file, "."], { cwd: out });
  }
  console.log(`built dist/${target} (server ${server})`);
}

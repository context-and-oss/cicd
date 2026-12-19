// Walk installed production edges from the selected project manifests only.
// Reading the root lockfile as a flat list would count every neighbouring app.
const fs = require("node:fs");
const path = require("node:path");
const root = process.cwd();
const seen = new Set();
const records = [];

function resolvePackage(from, name) {
  if (!/^(@[^/]+\/)?[^/]+$/.test(name) || name.includes("\\") || name.split("/").some(p => p === "." || p === "..")) {
    throw new Error("invalid dependency name");
  }
  for (let dir = from; dir === root || dir.startsWith(root + path.sep); dir = path.dirname(dir)) {
    const file = path.join(dir, "node_modules", name, "package.json");
    if (fs.existsSync(file)) return fs.realpathSync(file);
  }
}

function visit(file) {
  if (!file.startsWith(root + path.sep)) throw new Error("dependency outside the checkout");
  if (seen.has(file)) return;
  seen.add(file);
  const pkg = JSON.parse(fs.readFileSync(file, "utf8"));
  if (file.split(path.sep).includes("node_modules")) {
    const declared = typeof pkg.license === "string" ? pkg.license : pkg.license?.type;
    const license = /^SEE LICEN[CS]E IN /i.test(declared) ? undefined : declared;
    records.push({name: pkg.name, version: pkg.version, license});
  }
  const deps = {...pkg.peerDependencies, ...pkg.dependencies, ...pkg.optionalDependencies};
  for (const name of Object.keys(deps).sort()) {
    const target = resolvePackage(path.dirname(file), name);
    if (target) visit(target);
    else if (!Object.hasOwn(pkg.optionalDependencies || {}, name) &&
        !(pkg.peerDependenciesMeta?.[name]?.optional && !Object.hasOwn(pkg.dependencies || {}, name))) {
      throw new Error("missing installed dependency " + name);
    }
  }
}

for (const manifest of process.argv.slice(2)) visit(fs.realpathSync(manifest));
process.stdout.write(JSON.stringify(records));

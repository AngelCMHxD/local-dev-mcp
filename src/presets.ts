import fsSync from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

export interface PresetDefinition {
  name: string;
  label: string;
  description: string;
  commands: string[];
}

const PRESETS_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "presets");
const PREFERRED_ORDER = ["git-read", "git-write", "pkg-run", "pkg-install", "linters"];

let cachedBuiltInPresets: PresetDefinition[] | null = null;
let cachedBuiltInMap: Map<string, PresetDefinition> | null = null;

export function loadBuiltInPresets(dir = PRESETS_DIR): PresetDefinition[] {
  if (dir === PRESETS_DIR && cachedBuiltInPresets) return cachedBuiltInPresets;
  if (!fsSync.existsSync(dir)) return [];

  const files = fsSync
    .readdirSync(dir)
    .filter((f) => f.endsWith(".yaml") || f.endsWith(".yml"))
    .sort();

  const defs: PresetDefinition[] = [];
  for (const file of files) {
    const fullPath = path.join(dir, file);
    const raw = fsSync.readFileSync(fullPath, "utf8");
    const parsed = Bun.YAML.parse(raw) as Partial<PresetDefinition> | null;
    if (!parsed || typeof parsed !== "object") continue;

    const fallbackName = path.basename(file, path.extname(file));
    const name = typeof parsed.name === "string" && parsed.name.trim() ? parsed.name.trim() : fallbackName;
    const label = typeof parsed.label === "string" && parsed.label.trim() ? parsed.label.trim() : name;
    const description =
      typeof parsed.description === "string" ? parsed.description.trim() : "";
    const commands = Array.isArray(parsed.commands)
      ? parsed.commands.map((c) => String(c).trim()).filter(Boolean)
      : [];

    defs.push({ name, label, description, commands });
  }

  defs.sort((a, b) => {
    const ia = PREFERRED_ORDER.indexOf(a.name);
    const ib = PREFERRED_ORDER.indexOf(b.name);
    if (ia !== -1 && ib !== -1) return ia - ib;
    if (ia !== -1) return -1;
    if (ib !== -1) return 1;
    return a.name.localeCompare(b.name);
  });

  if (dir === PRESETS_DIR) {
    cachedBuiltInPresets = defs;
    cachedBuiltInMap = new Map(defs.map((d) => [d.name, d]));
  }
  return defs;
}

export function getBuiltInPresetMap(): Map<string, PresetDefinition> {
  if (!cachedBuiltInMap) {
    loadBuiltInPresets();
  }
  return cachedBuiltInMap ?? new Map();
}

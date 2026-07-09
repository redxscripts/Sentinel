import { readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ACTION_TO_MODULE } from "../utils/modules.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

const handlers = new Map();

async function loadModuleHandlers() {
  const modulesPath = path.join(__dirname, "..", "modules");
  let files;
  try {
    files = await readdir(modulesPath);
  } catch {
    return;
  }
  for (const file of files.filter((f) => f.endsWith(".js"))) {
    const mod = await import(path.join(modulesPath, file));
    const fn = mod.default || mod;
    if (typeof fn === "function") handlers.set(path.basename(file, ".js"), fn);
  }
}

export default {
  name: "guildAuditLogEntryCreate",
  async execute(client, entry) {
    if (!handlers.size) await loadModuleHandlers();

    const moduleId = ACTION_TO_MODULE.get(entry.actionType);
    if (!moduleId) return;

    const antinuke = client.antinuke;
    const guild = entry.guild;
    if (!guild) return;
    if (!antinuke.isModuleEnabled(guild.id, moduleId)) return;

    const executorId = entry.executorId;
    if (!executorId) return;
    if (executorId === client.user.id) return;
    if (client.config.antinuke.ignoredBots !== false) {
      const execUser = entry.executor;
      if (execUser?.bot) return;
    }

    const executor = await guild.members.fetch(executorId).catch(() => null);
    if (!executor) return;
    if (antinuke.isImmune(guild.id, executor)) return;

    const handler = handlers.get(moduleId);
    if (!handler) return;

    let reason = null;
    try {
      reason = await handler({ guild, executor, entry, antinuke });
    } catch (err) {
      return;
    }
    if (!reason) return;

    const triggered = antinuke.registerHit(guild.id, moduleId, executorId);
    if (!triggered) return;

    antinuke.clearHits(guild.id, moduleId, executorId);
    await antinuke.punish(guild, executor, moduleId, reason);
  }
};

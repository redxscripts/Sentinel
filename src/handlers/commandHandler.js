import { readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export async function loadCommands(client) {
  const commandsPath = path.join(__dirname, "..", "commands");
  let files;
  try {
    files = await readdir(commandsPath);
  } catch {
    return;
  }
  let count = 0;
  for (const file of files.filter((f) => f.endsWith(".js"))) {
    const mod = await import(path.join(commandsPath, file));
    const cmd = mod.default || mod;
    if (!cmd || !cmd.name) continue;
    client.commands.set(cmd.name, cmd);
    if (Array.isArray(cmd.aliases)) for (const a of cmd.aliases) client.commands.set(a, cmd);
    count++;
  }
  console.log(`Loaded ${count} command(s).`);
}

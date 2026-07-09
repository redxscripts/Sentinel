import { readdir } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export async function loadEvents(client) {
  const eventsPath = path.join(__dirname, "..", "events");
  let files;
  try {
    files = await readdir(eventsPath);
  } catch {
    return;
  }
  for (const file of files.filter((f) => f.endsWith(".js"))) {
    const mod = await import(path.join(eventsPath, file));
    const event = mod.default || mod;
    if (!event || !event.name) continue;
    if (event.once) client.once(event.name, (...args) => event.execute(client, ...args));
    else client.on(event.name, (...args) => event.execute(client, ...args));
    client.on("warn", () => {});
  }
  console.log(`Loaded ${files.filter((f) => f.endsWith(".js")).length} event(s).`);
}

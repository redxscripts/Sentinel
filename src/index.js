import { Client, GatewayIntentBits, Partials, Collection } from "discord.js";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { Database } from "./database/Database.js";
import { Antinuke } from "./structures/Antinuke.js";
import { loadEvents } from "./handlers/eventHandler.js";
import { loadCommands } from "./handlers/commandHandler.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

async function loadConfig() {
  try {
    const raw = await readFile(path.join(__dirname, "..", "config.json"), "utf-8");
    const cfg = JSON.parse(raw);
    if (process.env.TOKEN) cfg.token = process.env.TOKEN;
    if (process.env.CLIENT_ID) cfg.clientId = process.env.CLIENT_ID;
    if (process.env.OWNERS) cfg.owners = process.env.OWNERS.split(",").map((s) => s.trim());
    return cfg;
  } catch (err) {
    console.error("Failed to load config.json:", err.message);
    process.exit(1);
  }
}

const config = await loadConfig();

const client = new Client({
  intents: [
    GatewayIntentBits.Guilds,
    GatewayIntentBits.GuildMembers,
    GatewayIntentBits.GuildModeration,
    GatewayIntentBits.GuildIntegrations
  ],
  partials: [Partials.GuildMember, Partials.User]
});

client.config = config;
client.db = new Database(config.database.path);
client.antinuke = null;
client.commands = new Collection();

await client.db.init();
client.antinuke = new Antinuke(client);

await loadEvents(client);
await loadCommands(client);

client.once("ready", () => {
  console.log(`Logged in as ${client.user.tag} | Watching ${client.guilds.cache.size} guilds`);
});

client.login(config.token).catch((err) => {
  console.error("Login failed:", err.message);
  process.exit(1);
});

process.on("unhandledRejection", (err) => console.error("Unhandled rejection:", err));

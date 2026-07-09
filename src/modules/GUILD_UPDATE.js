const SENSITIVE = ["name", "icon", "splash", "banner", "owner_id", "region", "afk_channel_id", "system_channel_id"];

export default async function ({ entry }) {
  const changes = entry.changes || [];
  const touched = changes.map((c) => c.key);
  if (touched.some((k) => SENSITIVE.includes(k))) {
    return `Member edited server settings (${touched.join(", ")})`;
  }
  return null;
}

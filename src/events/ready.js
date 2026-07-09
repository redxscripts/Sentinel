export default {
  name: "ready",
  once: true,
  async execute(client) {
    console.log(`Sentinel is online as ${client.user.tag}`);
    await client.application?.fetch().catch(() => {});
  }
};

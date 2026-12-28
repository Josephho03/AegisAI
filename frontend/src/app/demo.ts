/** True only in the online demo, which plays back a recording (see demo/). Never true in the real product. */
export const DEMO = import.meta.env.MODE === "demo";
export const CODE = "https://github.com/Josephho03/AegisAI";
export const asset = (name: string) => `${import.meta.env.BASE_URL}${name}`;

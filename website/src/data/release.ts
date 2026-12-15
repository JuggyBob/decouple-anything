const REPO = "JuggyBob/decouple-anything";

interface ReleaseAsset {
  name?: string;
  browser_download_url?: string;
}

let tag = "";
let assets: ReleaseAsset[] = [];

try {
  const res = await fetch(`https://api.github.com/repos/${REPO}/releases/latest`, {
    headers: {
      Accept: "application/vnd.github+json",
      ...(process.env.GITHUB_TOKEN ? { Authorization: `Bearer ${process.env.GITHUB_TOKEN}` } : {}),
    },
    signal: AbortSignal.timeout(8000),
  });
  if (res.ok) {
    const rel = await res.json();
    tag = rel.tag_name ?? "";
    assets = rel.assets ?? [];
  }
} catch {}

export const releaseTag = tag;
export const releaseVersion = tag.replace(/^v/, "");
export const releaseUrl = tag ? `https://github.com/${REPO}/releases/tag/${tag}` : `https://github.com/${REPO}/releases/latest`;

export const assetUrl = (suffix: string): string => {
  const a = assets.find((x) => x.name?.endsWith(suffix));
  return a?.browser_download_url ?? `https://github.com/${REPO}/releases/latest/download/${suffix}`;
};

export const assetFor = (target: string): string => {
  const name = tag ? `decouple-anything-${tag}-${target}` : "";
  const a = tag
    ? assets.find((x) => x.name === name)
    : assets.find((x) => x.name?.endsWith(`-${target}`));
  if (a?.browser_download_url) return a.browser_download_url;
  return tag
    ? `https://github.com/${REPO}/releases/latest/download/${name}`
    : `https://github.com/${REPO}/releases/latest`;
};

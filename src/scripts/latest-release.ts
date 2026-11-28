const LATEST_RELEASE_URL = 'https://api.github.com/repos/biandratti/huginn-proxy/releases/latest';

interface LatestRelease {
	tag_name: string;
	html_url: string;
}

/**
 * Fills the badge with the latest GitHub release, read from the browser on every page load.
 * The badge stays hidden if the request fails (network error or GitHub API rate limit).
 */
export async function showLatestRelease(badge: HTMLAnchorElement): Promise<void> {
	try {
		const res = await fetch(LATEST_RELEASE_URL, {
			headers: { Accept: 'application/vnd.github+json' },
		});
		if (!res.ok) return;
		const release = (await res.json()) as LatestRelease;
		badge.textContent = release.tag_name;
		badge.href = release.html_url;
		badge.hidden = false;
	} catch {
		// Keep the badge hidden.
	}
}

// @ts-check
import sitemap from '@astrojs/sitemap';
import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';

const site = 'https://biandratti.github.io';
const base = '/huginn-proxy';
const ogImage = `${site}${base}/og-image.png`;
const ogImageAlt = 'Huginn Proxy: passive TLS, HTTP/2, and TCP SYN fingerprints';
const fontsHref =
	'https://fonts.googleapis.com/css2?family=JetBrains+Mono:ital,wght@0,400;0,600;1,400&display=swap';

export default defineConfig({
	site,
	base,
	trailingSlash: 'always',
	vite: {
		server: {
			watch: {
				ignored: ['**/target/**', '**/node_modules/**'],
			},
		},
	},
	redirects: {
		'/docs/deployment/': '/docs/containers/',
	},
	integrations: [
		starlight({
			components: {
				Footer: './src/components/Footer.astro',
				SiteTitle: './src/components/SiteTitle.astro',
			},
			title: 'Huginn Proxy',
			description:
				'High-performance reverse proxy with passive fingerprints via Huginn Net (MIT/Apache).',
			titleDelimiter: '·',
			logo: {
				src: './public/apple-touch-icon.png',
				alt: 'Huginn Proxy',
				replacesTitle: false,
			},
			social: [
				{
					icon: 'github',
					label: 'GitHub',
					href: 'https://github.com/biandratti/huginn-proxy',
				},
			],
			customCss: ['./src/styles/custom.css'],
			head: [
				{
					tag: 'link',
					attrs: {
						rel: 'preconnect',
						href: 'https://fonts.googleapis.com',
					},
				},
				{
					tag: 'link',
					attrs: {
						rel: 'preconnect',
						href: 'https://fonts.gstatic.com',
						crossorigin: 'anonymous',
					},
				},
				{
					tag: 'link',
					attrs: {
						rel: 'stylesheet',
						href: fontsHref,
						media: 'print',
						onload: "this.media='all'",
					},
				},
				{
					tag: 'noscript',
					content: `<link rel="stylesheet" href="${fontsHref}">`,
				},
				{
					tag: 'link',
					attrs: {
						rel: 'apple-touch-icon',
						sizes: '180x180',
						href: `${base}/apple-touch-icon.png`,
					},
				},
				{
					tag: 'link',
					attrs: {
						rel: 'manifest',
						href: `${base}/site.webmanifest`,
					},
				},
				{
					tag: 'meta',
					attrs: { property: 'og:image', content: ogImage },
				},
				{
					tag: 'meta',
					attrs: { property: 'og:image:width', content: '1200' },
				},
				{
					tag: 'meta',
					attrs: { property: 'og:image:height', content: '630' },
				},
				{
					tag: 'meta',
					attrs: { property: 'og:image:alt', content: ogImageAlt },
				},
				{
					tag: 'meta',
					attrs: { name: 'twitter:image', content: ogImage },
				},
				{
					tag: 'meta',
					attrs: { name: 'twitter:image:alt', content: ogImageAlt },
				},
				{
					tag: 'meta',
					attrs: { name: 'theme-color', content: '#0d1117' },
				},
			],
			favicon: '/favicon.ico',
			lastUpdated: true,
			tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 4 },
			sidebar: [
				{
					label: 'Getting started',
					items: [
						{ label: 'Documentation', slug: 'docs' },
						{ label: 'Getting started', slug: 'docs/getting-started' },
						{ label: 'Quick start', slug: 'docs/quick-example' },
					],
				},
				{
					label: 'Concepts',
					items: [{ label: 'How it works', slug: 'docs/how-it-works' }],
				},
				{
					label: 'Configuration',
					items: [
						{ label: 'Overview', slug: 'docs/configuration' },
						{
							label: 'Static',
							collapsed: false,
							items: [
								{ label: 'Listen', slug: 'docs/listen' },
								{ label: 'Timeout', slug: 'docs/timeout' },
								{ label: 'TLS', slug: 'docs/tls' },
								{ label: 'Fingerprinting', slug: 'docs/fingerprinting' },
								{ label: 'Logging', slug: 'docs/logging' },
								{ label: 'Telemetry', slug: 'docs/telemetry' },
							],
						},
						{
							label: 'Dynamic',
							collapsed: false,
							items: [
								{ label: 'Backends', slug: 'docs/backends' },
								{ label: 'Routes & Domains', slug: 'docs/routes' },
								{ label: 'Security', slug: 'docs/security' },
								{ label: 'IP filtering', slug: 'docs/ip-filtering' },
								{ label: 'Rate limiting', slug: 'docs/rate-limiting' },
								{ label: 'Headers', slug: 'docs/headers' },
							],
						},
					],
				},
				{
					label: 'Deployment',
					items: [
						{ label: 'Artifacts', slug: 'docs/artifacts' },
						{ label: 'Containers', slug: 'docs/containers' },
						{ label: 'Kubernetes', slug: 'docs/kubernetes' },
						{ label: 'eBPF TCP setup', slug: 'docs/ebpf-setup' },
						{ label: 'Observability', slug: 'docs/observability' },
					],
				},
				{
					label: 'Project',
					items: [
						{ label: 'Architecture', slug: 'docs/architecture' },
						{ label: 'Benchmarks', slug: 'docs/benchmarks' },
					],
				},
			],
		}),
		sitemap(),
	],
});

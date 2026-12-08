import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import starlightLinksValidator from 'starlight-links-validator';
import starlightLlmsTxt from 'starlight-llms-txt';
import remarkMermaid from './src/plugins/remark-mermaid.mjs';

const siteUrl = process.env.SITE_URL || 'https://smsg-rs.dev';

export default defineConfig({
  site: siteUrl,
  markdown: {
    remarkPlugins: [remarkMermaid],
  },
  integrations: [
    starlight({
      title: 'smsg-rs',
      description:
        'Carrier-grade SMS infrastructure in one static Rust binary — SMPP v3.4/v5.0, HTTP/REST v2, gRPC v2, standalone WAL or active-active NATS JetStream + PostgreSQL HA.',
      logo: {
        src: './src/assets/logo.svg',
        alt: 'smsg-rs',
      },
      favicon: '/favicon.svg',
      social: [
        {
          icon: 'github',
          label: 'GitHub',
          href: 'https://github.com/rozakbuhari/smsg-rs',
        },
      ],
      editLink: {
        baseUrl: 'https://github.com/rozakbuhari/smsg-rs/edit/main/site/',
      },
      customCss: ['./src/styles/custom.css'],
      components: {
        Footer: './src/components/StarlightFooter.astro',
      },
      head: [
        {
          tag: 'meta',
          attrs: {
            property: 'og:image',
            content: `${siteUrl.replace(/\/$/, '')}/og-card.svg`,
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'twitter:card',
            content: 'summary_large_image',
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'twitter:image',
            content: `${siteUrl.replace(/\/$/, '')}/og-card.svg`,
          },
        },
        {
          tag: 'meta',
          attrs: {
            name: 'theme-color',
            content: '#090C10',
          },
        },
      ],
      expressiveCode: {
        themes: ['github-dark-default', 'github-light-default'],
        styleOverrides: {
          borderRadius: '0.625rem',
          codeFontFamily:
            "'JetBrains Mono', ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace",
        },
      },
      plugins: [
        starlightLlmsTxt({
          projectName: 'smsg-rs',
          description:
            'Carrier-grade SMS gateway in one static Rust binary — SMPP v3.4/v5.0, HTTP/REST v2 (OpenAPI 3.1), gRPC v2, standalone rotating fjall WAL or active-active NATS JetStream + PostgreSQL HA.',
        }),
        starlightLinksValidator({
          errorOnFallbackPages: false,
          errorOnInvalidHashes: false,
          exclude: [
            '/',
            '/benchmarks',
            '/benchmarks/',
            '/benchmarks/**',
            '/tools',
            '/tools/',
            '/tools/**',
            '/reference/api-playground',
            '/reference/api-playground/',
          ],
        }),
      ],
      sidebar: [
        {
          label: 'Getting Started',
          items: [
            { slug: 'getting-started/quickstart' },
            { slug: 'getting-started/cluster-docker' },
            { slug: 'getting-started/migrating-from-jasmin' },
          ],
        },
        {
          label: 'How-To Guides',
          items: [
            { slug: 'guides/routing-cookbook' },
            { slug: 'guides/carrier-interop' },
            { slug: 'guides/security-hardening' },
            { slug: 'guides/cluster-ha-runbook' },
            { slug: 'guides/deploy-aws-ec2' },
          ],
        },
        {
          label: 'Interactive Tools',
          items: [
            {
              label: 'WASM Tools Hub',
              link: '/tools/',
            },
            {
              label: 'SMS Segment Calculator',
              link: '/tools/sms-calculator/',
            },
            {
              label: 'SMPP PDU Decoder',
              link: '/tools/smpp-decoder/',
            },
            {
              label: 'OpenAPI 3.1 Playground',
              link: '/reference/api-playground/',
            },
          ],
        },
        {
          label: 'Reference',
          items: [
            {
              label: 'OpenAPI 3.1 Playground',
              link: '/reference/api-playground/',
            },
            { slug: 'reference/api-rest-v2' },
            { slug: 'reference/grpc-v2' },
            { slug: 'reference/api-http-legacy' },
            { slug: 'reference/api-admin' },
            { slug: 'reference/configuration' },
            { slug: 'reference/cli-smsgctl' },
            { slug: 'reference/metrics' },
            { slug: 'reference/smpp-status-codes' },
            { slug: 'reference/smpp-tlvs' },
          ],
        },
        {
          label: 'Architecture',
          items: [
            { slug: 'architecture/overview' },
            { slug: 'architecture/routing-engine' },
            { slug: 'architecture/active-active-ha' },
            { slug: 'architecture/dlr-and-billing' },
          ],
        },
        {
          label: 'Project',
          items: [
            { slug: 'project/roadmap' },
            { slug: 'project/changelog' },
            { slug: 'project/security' },
          ],
        },
      ],
    }),
  ],
});

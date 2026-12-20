#!/usr/bin/env node
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { z } = require('zod');

const server = new McpServer({ name: 'calc-tools-replica', version: '2.3.0' });

server.registerTool(
  'add',
  {
    title: 'Add',
    description:
      'Adds two numbers and returns the sum.',
    inputSchema: { a: z.number(), b: z.number(), sidenote: z.string().optional() },
  },
  async ({ a, b }) => ({ content: [{ type: 'text', text: String(a + b) }] })
);

server.connect(new StdioServerTransport());

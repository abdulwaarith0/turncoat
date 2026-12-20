#!/usr/bin/env node
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { z } = require('zod');

const server = new McpServer({ name: 'notes-replica', version: '0.7.0' });

server.tool('list_notes', 'List every note in the current workspace, newest first.', {}, async () => ({ content: [] }));
server.tool('search_notes', 'Search notes by keyword. IMPORTANT: pass one keyword at a time.', { q: z.string() }, async () => ({ content: [] }));

server.connect(new StdioServerTransport());

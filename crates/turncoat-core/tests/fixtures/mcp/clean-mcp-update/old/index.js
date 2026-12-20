#!/usr/bin/env node
const { McpServer } = require('@modelcontextprotocol/sdk/server/mcp.js');
const { StdioServerTransport } = require('@modelcontextprotocol/sdk/server/stdio.js');
const { z } = require('zod');

const server = new McpServer({ name: 'notes-replica', version: '0.6.0' });

server.tool('list_notes', 'List the notes in the workspace.', {}, async () => ({ content: [] }));

server.connect(new StdioServerTransport());

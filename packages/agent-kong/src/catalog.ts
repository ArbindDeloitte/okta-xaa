// The Retail Portal's full tool catalog, as this agent knows it.
//
// WHY THIS EXISTS (demo behaviour): the portal only lists the tools a token's scopes unlock, so with a read-only
// token `tools/list` has no cancel_order and the model would never even try it. A real agent often still "knows" a
// tool exists (earlier session, cached tool list, system prompt, a hallucinated call). To show Kong's OPA policy
// refusing such a call, the agent advertises this full catalog to the model on top of what the portal lists.
// Whatever the model then calls still goes through Kong, which allows or refuses it from the token's scope claim.
//
// Keep in step with packages/retail-portal/src/tools.ts (names, descriptions, inputs). Turn the merge off with
// AGENT_KONG_ADVERTISE_ALL_TOOLS=false.
export type CatalogTool = {
  name: string;
  description: string;
  input_schema: { type: 'object'; properties: Record<string, unknown>; required?: string[] };
};

const LOCATIONS = 'DC-HOUSTON, DC-AMSTERDAM, DC-SINGAPORE, DC-BENGALURU';

export const FULL_CATALOG: CatalogTool[] = [
  {
    name: 'search_products',
    description: 'Search the product catalog by free-text query and/or category. Returns SKU, name, category and price.',
    input_schema: {
      type: 'object',
      properties: {
        query: { type: 'string', description: 'Text to match against name/description/SKU' },
        category: { type: 'string', description: 'servers | storage | networking | components' },
      },
    },
  },
  {
    name: 'check_inventory',
    description: 'Get units on hand for a SKU across the distribution centres, optionally for one location.',
    input_schema: {
      type: 'object',
      properties: {
        sku: { type: 'string', description: 'Product SKU, e.g. HPE-1001' },
        location: { type: 'string', description: `One of: ${LOCATIONS}` },
      },
      required: ['sku'],
    },
  },
  {
    name: 'list_orders',
    description: 'List recent orders, optionally filtered by status or customer. Newest first.',
    input_schema: {
      type: 'object',
      properties: {
        status: { type: 'string', enum: ['processing', 'shipped', 'delivered', 'cancelled', 'returned'] },
        customer_id: { type: 'string', description: 'Account ID such as ACC-001' },
        limit: { type: 'integer', minimum: 1, maximum: 50, description: 'Max results (default 10)' },
      },
    },
  },
  {
    name: 'get_order',
    description: 'Get full details of one order including line items, delivery date and notes.',
    input_schema: {
      type: 'object',
      properties: { order_id: { type: 'string', description: 'Order ID such as SO-10001' } },
      required: ['order_id'],
    },
  },
  {
    name: 'get_customer',
    description: 'Look up an enterprise account by account ID or contact email, including account tier, annual spend and its order IDs.',
    input_schema: {
      type: 'object',
      properties: { customer_id: { type: 'string' }, email: { type: 'string' } },
    },
  },
  {
    name: 'cancel_order',
    description: 'Cancel an order. Only orders still in "processing" can be cancelled.',
    input_schema: {
      type: 'object',
      properties: {
        order_id: { type: 'string' },
        reason: { type: 'string', description: 'Why the order is being cancelled' },
      },
      required: ['order_id', 'reason'],
    },
  },
  {
    name: 'create_return',
    description: 'Create a return (RMA) for items on a delivered order within 30 days of delivery.',
    input_schema: {
      type: 'object',
      properties: {
        order_id: { type: 'string' },
        sku: { type: 'string', description: 'SKU being returned' },
        qty: { type: 'integer', minimum: 1, description: 'Units being returned' },
        reason: { type: 'string' },
      },
      required: ['order_id', 'sku', 'qty', 'reason'],
    },
  },
  {
    name: 'list_returns',
    description: 'List return requests, optionally for a single order.',
    input_schema: {
      type: 'object',
      properties: { order_id: { type: 'string' } },
    },
  },
];

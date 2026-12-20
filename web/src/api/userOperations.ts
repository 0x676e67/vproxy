import { queries, type Query, type Schema } from "./contract";
import { ApiError } from "./error";
import { nextRevision } from "./proxy";

export type UserOperation = Schema<"OperationResult">;
export type UserOperationPage = Schema<"OperationPage">;
export type UserOperationOptions = Query<"/proxy/user-operations">;

function checkReceipt(operation: UserOperation) {
  if (
    operation.result.state === "saved" &&
    operation.result.saved_revision !==
      nextRevision(operation.expected_revision)
  )
    throw new ApiError("format");
}

/** Display only the recorded result. Web edits never reserve or replay operations. */
export function userOperation(
  operation: UserOperation,
  expectedId?: string,
): UserOperation {
  if (expectedId !== undefined && operation.id !== expectedId)
    throw new ApiError("format");
  checkReceipt(operation);
  return operation;
}

/** Sequence is a descending keyset cursor, independent of policy revision. */
export function userOperationPage(
  page: UserOperationPage,
  options: UserOperationOptions,
): UserOperationPage {
  const { items, next_cursor } = page;
  const limit =
    options.limit ?? queries["/proxy/user-operations"].limit.default;
  if (
    items.length > limit ||
    new Set(items.map((item) => item.id)).size !== items.length ||
    (next_cursor !== null &&
      (items.length !== limit || items.at(-1)?.sequence !== next_cursor))
  )
    throw new ApiError("format");
  let before = options.before;
  for (const item of items) {
    checkReceipt(item);
    if (
      item.node_id !== items[0].node_id ||
      (before !== undefined && BigInt(item.sequence) >= BigInt(before))
    )
      throw new ApiError("format");
    before = item.sequence;
  }
  return page;
}

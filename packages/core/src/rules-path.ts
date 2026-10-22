/**
 * Locating the bundled rule set.
 *
 * The rules ship inside the package, so a published install and a checkout
 * both resolve them the same way: relative to this module.
 */

import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

/** Directory holding the rule files shipped with this package. */
export function bundledRuleDir(): string {
	return resolve(dirname(fileURLToPath(import.meta.url)), "..", "rules");
}

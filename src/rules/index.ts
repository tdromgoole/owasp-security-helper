import { phpFrameworkRules } from "./phpFrameworkRules";
export { additionalLanguageRules } from "./additionalLanguageRules";
export { frameworkRules } from "./frameworkRules";
import { frameworkRules } from "./frameworkRules";
import { additionalLanguageRules } from "./additionalLanguageRules";
export { sqlRules } from "./sqlRules";
export { owaspRules } from "./owaspRules";
export { cspRules } from "./cspRules";
export { generalRules } from "./generalRules";
export { phpRules } from "./phpRules";
export { jsRules } from "./jsRules";
export { phpInputValidationRules } from "./phpInputValidationRules";
export { httpHeaderRules } from "./httpHeaderRules";
export { inputValidationRules } from "./inputValidationRules";
export { cisaRules } from "./cisaRules";

import { sqlRules } from "./sqlRules";
import { owaspRules } from "./owaspRules";
import { cspRules } from "./cspRules";
import { generalRules } from "./generalRules";
import { phpRules } from "./phpRules";
import { jsRules } from "./jsRules";
import { phpInputValidationRules } from "./phpInputValidationRules";
import { httpHeaderRules } from "./httpHeaderRules";
import { inputValidationRules } from "./inputValidationRules";
import { cisaRules } from "./cisaRules";
import { SecurityRule } from "../types";

/** The complete, ordered list of all bundled security rules. */
export const ALL_RULES: SecurityRule[] = [
	...owaspRules,
	...cspRules,
	...generalRules,
	...phpRules,
	...phpFrameworkRules,
	...jsRules,
	...sqlRules,
	...additionalLanguageRules,
	...frameworkRules,
	...phpInputValidationRules,
	...httpHeaderRules,
	...inputValidationRules,
	...cisaRules,
];

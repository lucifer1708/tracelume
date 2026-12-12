/**
 * Tracelume SDK for Node.js.
 *
 *     import * as tracelume from "tracelume-sdk";
 *     tracelume.init({ serviceName: "checkout-api" });
 *     app.use(tracelume.middleware());
 *     tracelume.security.login("alice", false, { reason: "invalid password" });
 */
export { init, type InitOptions, type Tracelume } from "./setup";
export { middleware, wrapHandler, type MiddlewareOptions } from "./middleware";
export { setUser, redactQuery, clientIp } from "./context";
export { log } from "./logger";
export * as security from "./security";

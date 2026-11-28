// bcryptjs imports node's `crypto` only as a fallback when Web Crypto is
// missing, and Workers always provide Web Crypto. Aliasing `crypto` here keeps
// the Sites bundle free of node built-ins; the fallback path throws and is
// caught inside bcryptjs, which then uses crypto.getRandomValues().
export default {};

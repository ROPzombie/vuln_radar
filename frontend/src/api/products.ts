import type { Product } from "../lib/identity";
import { api, unwrap } from "./client";

/** Products the vulnerability data names, for the product pickers: vendor or product containing the words of `q`. */
export async function searchProducts(q: string): Promise<Product[]> {
  return unwrap(await api.GET("/api/identity/products", { params: { query: { q } } }));
}

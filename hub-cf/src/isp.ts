// Cloudflare 边缘原生三网 ASN 识别（支持 ?isp= 显式覆写）

export type IspCode = "ct" | "cu" | "cmcc" | "default";

const CT_ASNS = new Set<number>([
  4134, 4809, 4812, 4816, 4835, 17638, 23724, 134756, 134764, 134768, 140061, 141998,
]);

const CU_ASNS = new Set<number>([
  4837, 9929, 17621, 17622, 17623, 17816, 10099, 134542, 134543, 138421,
]);

const CMCC_ASNS = new Set<number>([
  9808, 56040, 56041, 56042, 56044, 56046, 56047, 56048, 24400, 24444, 24445, 24547, 38019,
  45057, 58453, 132525, 134810,
]);

export function normalizeIspParam(raw: string | null | undefined): IspCode | null {
  const s = (raw || "").trim().toLowerCase();
  if (s === "ct" || s === "telecom") return "ct";
  if (s === "cu" || s === "unicom") return "cu";
  if (s === "cmcc" || s === "cm" || s === "mobile") return "cmcc";
  if (s === "default") return "default";
  return null;
}

export function detectIspFromRequest(request: Request, url: URL): IspCode {
  const explicit = normalizeIspParam(url.searchParams.get("isp"));
  if (explicit) return explicit;

  const cf = (request as Request & { cf?: { asn?: number | string; asOrganization?: string } }).cf;
  if (!cf) return "default";

  const asnNum = Number(cf.asn);
  if (Number.isInteger(asnNum) && asnNum > 0) {
    if (CT_ASNS.has(asnNum)) return "ct";
    if (CU_ASNS.has(asnNum)) return "cu";
    if (CMCC_ASNS.has(asnNum)) return "cmcc";
  }

  const org = typeof cf.asOrganization === "string" ? cf.asOrganization : "";
  if (/chinanet|china telecom|chinatelecom/i.test(org)) return "ct";
  if (/china unicom|china169|cncgroup/i.test(org)) return "cu";
  if (/china mobile|cmnet|cmcc/i.test(org)) return "cmcc";

  return "default";
}

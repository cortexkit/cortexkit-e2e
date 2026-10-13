import sourceFetchAliasesJson from "../../chaos/source-fetch-aliases.json" with { type: "json" };

export type SourceFetchAliases = Readonly<Record<string, string>>;

const sourceFetchAliases: SourceFetchAliases = Object.freeze(sourceFetchAliasesJson);

// Even at a relocated origin, require the pinned sourceRepository and observed HEAD SHA.
export function checkoutOriginMatchesPin(
  repository: string,
  expectedGitSha: string,
  checkout: { sourceRepository: unknown; originUrl: unknown; observedGitSha: unknown },
  aliases: SourceFetchAliases = sourceFetchAliases,
): boolean {
  if (checkout.sourceRepository !== repository || checkout.observedGitSha !== expectedGitSha) return false;
  const alias = Object.hasOwn(aliases, repository) ? aliases[repository] : undefined;
  return checkout.originUrl === repository || checkout.originUrl === `${repository}.git`
    || (alias !== undefined && (checkout.originUrl === alias || checkout.originUrl === `${alias}.git`));
}

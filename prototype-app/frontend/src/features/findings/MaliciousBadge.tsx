/**
 * Text badge for a malicious package. Reuses the critical-tone source badge (the KEV pattern), so it carries a word
 * and a title rather than colour alone.
 */
export function MaliciousBadge() {
  return (
    <span className="cve-source-badge kev" title="Known malicious package: remove it and rotate credentials, do not upgrade">
      Malicious
    </span>
  );
}

import { readFile } from 'node:fs/promises';
import { join } from 'node:path';

const directory = process.argv[2];
const readJson = async file => JSON.parse(await readFile(join(directory, file), 'utf8'));
const [report, sbom] = await Promise.all([readJson('trivy.json'), readJson('sbom.cdx.json')]);
const excluded = /^(?:mariadb-java-client|mysql-connector-j|mssql-jdbc|h2|ojdbc\d+|orai18n|quarkus-jdbc-(?:h2|mariadb|mssql|mysql|oracle)(?:-deployment)?)$/;
const packages = new Set(sbom.components.filter(component => component.purl?.startsWith('pkg:maven/')).map(component => component.name));
const findings = report.Results.flatMap(result => result.Vulnerabilities ?? []);
if ([...packages].some(name => excluded.test(name)) ||
    findings.some(vulnerability => excluded.test(vulnerability.PkgName.split(':').at(-1)))) {
  throw new Error('Trivy or CycloneDX found a JDBC package excluded from the optimized image');
}
for (const name of ['postgresql', 'aws-advanced-jdbc-wrapper']) {
  if (!packages.has(name)) {
    throw new Error('The optimized SBOM is missing required JDBC package ' + name);
  }
}
console.log('Verified PostgreSQL and AWS JDBC Wrapper in the SBOM and no findings for excluded JDBC packages.');

import {readFile,writeFile} from 'node:fs/promises';
import {createHash} from 'node:crypto';
import {join} from 'node:path';
import {inspectCompatibility} from '../../../scripts/lib/upstream.mjs';

const hash=bytes=>'sha256:'+createHash('sha256').update(bytes).digest('hex');
export async function historicalUpgradeTargets({targets,architecture,root,evidence,call}) {
  const record=JSON.parse(await readFile('releases/records/v26.8.2-r10.json','utf8'));
  if(record.status!=='published'||record.plan.keycloakVersion!=='26.8.2') throw Error('Historical source record mismatch');
  const baseline=JSON.parse(await readFile('config/upstream-compatibility.json','utf8'));
  const review=await inspectCompatibility('26.8.2',25,baseline);
  if(review.warnings.length) throw Error('Historical launcher/Java review failed: '+review.warnings.join('; '));
  const upgraded=[];
  for(const target of targets) {
    const published=record.plan.images.find(image=>image.profile===target.profile);
    const parent=published.children.find(child=>child.architecture===architecture).digest;
    const source='quay.io/rambow-cloud/keycloak@'+parent;
    const reference='localhost/keycloak-operator-'+target.profile+':previous',layout=join(root,target.profile+'-previous'),output=join(root,target.profile+'-previous.tar');
    call('skopeo',['copy','--preserve-digests','docker://'+source,'oci:'+layout+':candidate'],{timeout:300000});
    const index=JSON.parse(await readFile(join(layout,'index.json'),'utf8'));
    if(index.manifests.length!==1||index.manifests[0].digest!==parent) throw Error('Historical fixture must retain one exact native child');
    const manifestBytes=await readFile(join(layout,'blobs/sha256',parent.slice(7)));
    const parentManifest=JSON.parse(manifestBytes);
    const configBytes=await readFile(join(layout,'blobs/sha256',parentManifest.config.digest.slice(7)));
    const parentConfig=JSON.parse(configBytes);
    if(hash(manifestBytes)!==parent||hash(configBytes)!==parentManifest.config.digest||parentConfig.architecture!==architecture||parentConfig.os!=='linux'||
      parentConfig.config.User!=='65532:65532'||JSON.stringify(parentConfig.config.Entrypoint)!==JSON.stringify(['/opt/keycloak/bin/kc.sh'])||
      parentConfig.config.Labels?.['org.opencontainers.image.version']!=='26.8.2') throw Error('Historical published child identity mismatch');
    call('skopeo',['copy','--preserve-digests','oci:'+layout+':candidate','oci-archive:'+output+':'+reference],{timeout:300000});
    const scanDirectory=join(evidence,target.profile+'-historical-scan');
    call('node',['scripts/scan-image.mjs',layout,scanDirectory],{timeout:1200000,env:{...process.env,BUILD_PROFILE:target.profile,BUILD_ARCH:architecture,SCAN_RUNTIME:record.plan.imageLock.runtime,SCAN_HEAD_SHA:process.env.SOURCE_HEAD}});
    const scan=JSON.parse(await readFile(join(scanDirectory,'summary.json'),'utf8'));
    if(scan.status!=='complete'||scan.architecture!==architecture||scan.profile!==target.profile) throw Error('Historical scanner/coverage failure');
    call('kind',['load','image-archive',output,'--name','operator-test'],{timeout:300000});
    const rows=call('podman',['exec','operator-test-control-plane','ctr','-n','k8s.io','images','list']).stdout.trim().split('\n').slice(1).map(line=>line.trim().split(/\s+/));
    const imported=rows.find(row=>row[2]===parent);if(!imported) throw Error('Historical fixture digest not retained');
    if(!rows.some(row=>row[0]===reference&&row[2]===parent)) call('podman',['exec','operator-test-control-plane','ctr','-n','k8s.io','images','tag',imported[0],reference]);
    upgraded.push({...target,reference,digest:parent,configDigest:parentManifest.config.digest,rootfsDiffIds:parentConfig.rootfs.diff_ids,archiveSha256:hash(await readFile(output)).slice(7),
      currentVersion:'26.8.2',nextVersion:'26.8.4',nextReference:target.reference,nextDigest:target.digest,nextConfigDigest:target.configDigest,nextRootfsDiffIds:target.rootfsDiffIds,
      destination:{version:'26.8.4',digest:target.digest,configDigest:target.configDigest,archiveSha256:target.archiveSha256,scan:target.scan},
      historicalSource:{release:record.plan.tag,publishedTag:published.tag,parentDigest:parent,parentConfigDigest:parentManifest.config.digest,
        fixtureDigest:parent,retainedParentLayers:parentManifest.layers.length,addedLauncherLayers:0,
        startupReview:review,historicalScan:scan,publishEligible:false},
      derivedChange:'Unmodified published 26.8.2-r10 child (already includes the native static Go launcher); destination is the exact current-run gated 26.8.4 artifact.'});
  }
  await writeFile(join(evidence,'upgrade-scope.json'),JSON.stringify({from:'26.8.2',to:'26.8.4',historicalRetrofit:false,destinationGatesUnchanged:true},null,2)+'\n');
  return upgraded;
}

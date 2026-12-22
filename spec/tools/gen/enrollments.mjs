import { b64u, enrollProofString, inviteKeyOf, verifySig } from '../reference-verifier.mjs';
import { NOW, AUD, AUD2, K, codeOf, enrollProof } from './core.mjs';

// Invite-key derivation and the signed bytes of an enrollment (spec 03 section
// 3.2), so an SDK can pin each value on its own.
export const enrollVectors = [
  ['enrollment-newbie', codeOf('i1'), { aud: AUD, kid: K.newbie.kid, name: 'newbie', ts: NOW }],
  ['enrollment-other-aud', codeOf('i1'), { aud: AUD2, kid: K.newbie.kid, name: 'newbie', ts: NOW }],
  ['enrollment-zero-code', b64u(Buffer.alloc(32)), { aud: AUD, kid: K.newbie2.kid, name: 'A.b_c-9', ts: 0 }],
  ['enrollment-ones-code', b64u(Buffer.alloc(32, 0xff)), { aud: AUD, kid: K.mallory.kid, name: 'z'.repeat(64), ts: 999999999999 }],
].map(([id, code, fields]) => {
  const { seed, invite_key, invite_id } = inviteKeyOf(code);
  const signing = enrollProofString(fields);
  const invite_proof = enrollProof(code, fields);
  if (!verifySig(invite_key, signing, invite_proof)) throw new Error(`${id}: the proof does not verify`);
  return {
    id, code, seed_hex: seed.toString('hex'), invite_key, invite_id, ...fields,
    signing_string_lines: signing.split('\n'), invite_proof,
  };
});

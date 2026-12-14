/*!
 * Copyright (c) 2023 Digital Bazaar, Inc. All rights reserved.
 */
import { describe, it, expect } from 'vitest'
import * as EcdsaMultikey from '../../src/index.js'
import {
  mockKeyEcdsaSecp256,
  mockKeyEcdsaSecp384,
  mockKeyEcdsaSecp521
} from './mock-data.js'

describe('EcdsaMultikey', () => {
  describe('module', () => {
    it('should have proper exports', async () => {
      expect(EcdsaMultikey).toHaveProperty('generate')
      expect(EcdsaMultikey).toHaveProperty('from')
      expect(EcdsaMultikey).toHaveProperty('fromJwk')
      expect(EcdsaMultikey).toHaveProperty('toJwk')
    })
  })

  describe('EcdsaKeyPairClass', () => {
    const { EcdsaKeyPairClass } = EcdsaMultikey

    it('should list one multibase header for each curve', async () => {
      expect(EcdsaKeyPairClass.multibaseHeaders).toEqual([
        'zDna',
        'z82L',
        'z2J9'
      ])
    })

    it('should generate a key pair for the requested curve', async () => {
      const keyPair = await EcdsaKeyPairClass.generate({ curve: 'P-384' })
      expect(keyPair.publicKeyMultibase?.startsWith('z82L')).toBe(true)
    })

    it('should import a key pair from a publicKeyMultibase', async () => {
      const generated = await EcdsaKeyPairClass.generate()
      const publicKeyMultibase = generated.publicKeyMultibase!
      const keyPair = await EcdsaKeyPairClass.from({ publicKeyMultibase })
      expect(keyPair.publicKeyMultibase).toBe(publicKeyMultibase)
      expect(keyPair.secretKeyMultibase).toBeUndefined()
    })

    it('should reject a seed', async () => {
      await expect(
        EcdsaKeyPairClass.generate({ seed: new Uint8Array(32) })
      ).rejects.toThrow('"seed" is not supported')
    })
  })

  describe('ECDSA_CURVE_INFO', () => {
    it('multibaseHeader should match generated public keys per curve', async () => {
      for (const info of Object.values(EcdsaMultikey.ECDSA_CURVE_INFO)) {
        const keyPair = await EcdsaMultikey.generate({ curve: info.curve })
        expect(
          keyPair.publicKeyMultibase?.startsWith(info.multibaseHeader)
        ).toBe(true)
      }
    })
  })

  describe('algorithm', () => {
    it('deriveSecret() should not be supported by default', async () => {
      const keyPair = await EcdsaMultikey.generate({ curve: 'P-256' })

      let err: any
      try {
        await keyPair.deriveSecret({ publicKey: keyPair })
      } catch (e) {
        err = e
      }
      expect(err).toBeDefined()
      expect(err.name).toBe('NotSupportedError')
    })

    it('deriveSecret() should produce a shared secret', async () => {
      const keyPair1 = await EcdsaMultikey.generate({
        curve: 'P-256',
        keyAgreement: true
      })
      const keyPair2 = await EcdsaMultikey.generate({
        curve: 'P-256',
        keyAgreement: true
      })

      const secret1 = await keyPair1.deriveSecret({ publicKey: keyPair2 })
      const secret2 = await keyPair2.deriveSecret({ publicKey: keyPair1 })

      expect(secret1).toEqual(secret2)
    })
  })

  describe('fingerprint', () => {
    it('fingerprint() returns the publicKeyMultibase', async () => {
      const keyPair = await EcdsaMultikey.generate({ curve: 'P-256' })

      expect(keyPair.fingerprint()).toBe(keyPair.publicKeyMultibase)
    })

    it('verifyFingerprint() verifies its own fingerprint', async () => {
      const keyPair = await EcdsaMultikey.generate({ curve: 'P-256' })

      const result = keyPair.verifyFingerprint({
        fingerprint: keyPair.fingerprint()
      })
      expect(result.verified).toBe(true)
    })

    it('verifyFingerprint() rejects a mismatched fingerprint', async () => {
      const keyPair = await EcdsaMultikey.generate({ curve: 'P-256' })

      const result = keyPair.verifyFingerprint({ fingerprint: 'zNotTheKey' })
      expect(result.verified).toBe(false)
    })
  })

  describe('from', () => {
    it('should error if publicKeyMultibase property is missing', async () => {
      let error: any
      try {
        await EcdsaMultikey.from({})
      } catch (e) {
        error = e
      }
      expect(error).toBeInstanceOf(TypeError)
      expect(error.message).toBe(
        'The "publicKeyMultibase" property is required.'
      )
    })
  })

  describe('Backwards compat with EcdsaSecp256r1VerificationKey2019', () => {
    it('Multikey should import properly', async () => {
      const keyPair = await EcdsaMultikey.from(mockKeyEcdsaSecp256)
      const data = new TextEncoder().encode('test data goes here')
      const signature = await keyPair.didKeySigner().sign({ data })

      expect(await keyPair.verifier().verify({ data, signature })).toBe(true)
    })
  })

  describe('Backwards compat with EcdsaSecp384r1VerificationKey2019', () => {
    it('Multikey should import properly', async () => {
      const keyPair = await EcdsaMultikey.from(mockKeyEcdsaSecp384)
      const data = new TextEncoder().encode('test data goes here')
      const signature = await keyPair.signer().sign({ data })

      expect(await keyPair.verifier().verify({ data, signature })).toBe(true)
    })
  })

  describe('Backwards compat with EcdsaSecp521r1VerificationKey2019', () => {
    it('Multikey should import properly', async () => {
      const keyPair = await EcdsaMultikey.from(mockKeyEcdsaSecp521)
      const data = new TextEncoder().encode('test data goes here')
      const signature = await keyPair.signer().sign({ data })

      expect(await keyPair.verifier().verify({ data, signature })).toBe(true)
    })
  })
})

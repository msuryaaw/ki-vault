import { invoke } from '@tauri-apps/api/core';
import type { VaultStatus, VaultSummary, CommandError } from '../types/vault';

/**
 * Normalizes unknown errors from Tauri IPC into a structured CommandError
 */
export function normalizeError(err: unknown): CommandError {
  if (err && typeof err === 'object') {
    const maybeCommandError = err as Record<string, unknown>;
    if (
      typeof maybeCommandError.code === 'string' &&
      typeof maybeCommandError.message === 'string'
    ) {
      return {
        code: maybeCommandError.code,
        message: maybeCommandError.message,
      };
    }
  }
  if (typeof err === 'string') {
    return {
      code: 'Internal',
      message: err,
    };
  }
  return {
    code: 'Internal',
    message: 'An unexpected error occurred.',
  };
}

/**
 * Checks the current lifecycle state of the vault.
 */
export async function getVaultStatus(): Promise<VaultStatus> {
  try {
    return await invoke<VaultStatus>('get_vault_status');
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Retrieves non-sensitive vault metadata (name, IDs, timestamps).
 * Only succeeds if vault is Unlocked.
 */
export async function getVaultSummary(): Promise<VaultSummary> {
  try {
    return await invoke<VaultSummary>('get_vault_summary');
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Creates a new .kivault file atomically and transitions to Locked.
 */
export async function createVault(
  vaultPath: string,
  vaultName: string,
  masterPassword: string
): Promise<void> {
  try {
    await invoke<void>('create_vault', {
      vaultPath,
      vaultName,
      masterPassword,
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Unlocks the active vault (or initialises from vaultPath if provided).
 */
export async function unlockVault(masterPassword: string, vaultPath?: string): Promise<void> {
  try {
    await invoke<void>('unlock_vault', {
      masterPassword,
      vaultPath: vaultPath || null,
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Flushes in-memory SQLite state to disk, zeroizes memory, and locks the vault.
 */
export async function lockVault(): Promise<void> {
  try {
    await invoke<void>('lock_vault');
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Changes the vault's master password by rotating the KEK and rewrapping the VDK.
 */
export async function changeMasterPassword(
  currentMasterPassword: string,
  newMasterPassword: string
): Promise<void> {
  try {
    await invoke<void>('change_master_password', {
      currentMasterPassword,
      newMasterPassword,
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Creates an encrypted snapshot of the active vault at destinationPath.
 * Requires the vault to be Unlocked.
 */
export async function createBackup(destinationPath: string): Promise<void> {
  try {
    await invoke<void>('create_backup', {
      destinationPath,
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Restores an encrypted backup (.kivault) into the active vault.
 * Requires the active vault to be Unlocked, valid backup password, and confirmation token.
 */
export async function restoreBackup(
  backupPath: string,
  backupMasterPassword: string,
  confirmation: string
): Promise<void> {
  try {
    await invoke<void>('restore_backup', {
      backupPath,
      backupMasterPassword,
      confirmation,
    });
  } catch (err) {
    throw normalizeError(err);
  }
}

/**
 * Renames the active unlocked vault's display name in vault_metadata.
 * Persists atomically without changing the physical .kivault file path.
 */
export async function renameVault(newName: string): Promise<void> {
  try {
    await invoke<void>('rename_vault', { newName });
  } catch (err) {
    throw normalizeError(err);
  }
}

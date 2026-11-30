import React, { useState } from 'react';
import { open } from '@tauri-apps/plugin-dialog';
import { useVault } from '../stores/VaultContext';
import { Input } from '../components/Input';
import { Button } from '../components/Button';
import { FolderOpen, KeyRound, PlusCircle, Shield } from 'lucide-react';

interface UnlockVaultProps {
  onSwitchToCreate?: () => void;
}

export const UnlockVault: React.FC<UnlockVaultProps> = ({ onSwitchToCreate }) => {
  const { status, unlockVault, loading, error, clearError } = useVault();

  const [password, setPassword] = useState('');
  const [vaultPath, setVaultPath] = useState('');
  const [clientError, setClientError] = useState<string | null>(null);

  const handleSelectVaultFile = async () => {
    try {
      const selected = await open({
        multiple: false,
        directory: false,
        filters: [{ name: 'KiVault Container', extensions: ['kivault'] }],
      });
      if (typeof selected === 'string' && selected.length > 0) {
        setClientError(null);
        clearError();
        setVaultPath(selected);
      }
    } catch {
      setClientError('Failed to open file picker dialog.');
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setClientError(null);
    clearError();

    if (!password) {
      setClientError('Master password is required.');
      return;
    }

    if (status === 'Uninitialised' && !vaultPath.trim()) {
      setClientError('Vault path is required when initialising from disk.');
      return;
    }

    try {
      await unlockVault(password, status === 'Uninitialised' ? vaultPath.trim() : undefined);
      // Clear password state immediately upon unlock attempt completion
      setPassword('');
    } catch {
      // Error handled in VaultContext
    }
  };

  return (
    <div className="w-full max-w-md mx-auto space-y-6">
      <div className="text-center space-y-2">
        <div className="inline-flex h-14 w-14 items-center justify-center rounded-2xl bg-black border border-white/20 shadow-xl">
          <Shield className="h-7 w-7 text-white" />
        </div>
        <h2 className="text-2xl font-bold tracking-tight text-foreground">Unlock KiVault</h2>
        <p className="text-xs text-muted-foreground">
          Enter your master password to decrypt the in-memory database.
        </p>
      </div>

      <form
        onSubmit={handleSubmit}
        className="rounded-xl border border-border bg-card p-6 shadow-xl space-y-4"
      >
        {status === 'Uninitialised' && (
          <div className="space-y-1.5">
            <label className="block text-xs font-medium text-foreground">Vault File (.kivault)</label>
            <div className="flex items-center gap-2">
              <div className="flex-1 min-w-0 rounded-lg border border-border bg-background px-3 py-2 text-xs text-foreground truncate">
                {vaultPath ? (
                  <span title={vaultPath}>{vaultPath}</span>
                ) : (
                  <span className="text-muted-foreground">No vault file selected</span>
                )}
              </div>
              <Button
                type="button"
                variant="secondary"
                size="sm"
                onClick={handleSelectVaultFile}
                disabled={loading}
              >
                <FolderOpen className="mr-1.5 h-3.5 w-3.5" /> Browse
              </Button>
            </div>
            <p className="text-[11px] text-muted-foreground">
              Select your encrypted .kivault container file.
            </p>
          </div>
        )}

        <Input
          label="Master Password"
          type="password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          placeholder="Enter your master password"
          helperText="Minimum 8 characters. Use a combination of letters, numbers, and symbols."
          exampleText="e.g. At least 8 unique characters for vault protection"
          disabled={loading}
          autoFocus
          required
        />

        <div
          aria-live="polite"
          className={`min-h-[3rem] rounded-lg border p-3 text-xs break-words ${
            clientError || error
              ? 'border-destructive/40 bg-destructive/15 text-destructive'
              : 'border-transparent bg-transparent invisible'
          }`}
        >
          {clientError ||
            (error?.code === 'AuthenticationFailed'
              ? 'Incorrect master password or corrupted vault. Please verify your password.'
              : error?.message) ||
            '\u00A0'}
        </div>

        <Button type="submit" className="w-full" size="lg" loading={loading}>
          <KeyRound className="mr-2 h-4 w-4" /> Unlock Vault
        </Button>
      </form>

      {onSwitchToCreate && (
        <div className="text-center">
          <button
            type="button"
            onClick={onSwitchToCreate}
            className="text-xs text-muted-foreground hover:text-foreground transition-colors inline-flex items-center gap-1"
          >
            <PlusCircle className="h-3.5 w-3.5" /> Belum punya vault? Buat vault baru
          </button>
        </div>
      )}
    </div>
  );
};

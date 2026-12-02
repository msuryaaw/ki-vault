import React from 'react';
import { createPortal } from 'react-dom';
import { cn } from '../lib/utils';

export interface ModalProps {
  children: React.ReactNode;
  size?: 'sm' | 'md' | 'lg';
  onBackdropClick?: () => void;
  panelClassName?: string;
  overlayClassName?: string;
}

const sizeStyles = {
  sm: 'max-w-md',
  md: 'max-w-lg',
  lg: 'max-w-2xl',
};

export const Modal: React.FC<ModalProps> = ({
  children,
  size = 'md',
  onBackdropClick,
  panelClassName,
  overlayClassName,
}) => {
  const content = (
    <div
      onClick={
        onBackdropClick
          ? (e) => {
              if (e.target === e.currentTarget) {
                onBackdropClick();
              }
            }
          : undefined
      }
      className={cn(
        'fixed inset-0 z-50 flex items-center justify-center bg-black/60 backdrop-blur-sm p-4',
        overlayClassName
      )}
    >
      <div
        className={cn(
          'w-full rounded-2xl border border-border bg-card shadow-2xl overflow-hidden flex flex-col max-h-[90vh]',
          sizeStyles[size],
          panelClassName
        )}
      >
        {children}
      </div>
    </div>
  );

  return typeof document !== 'undefined' ? createPortal(content, document.body) : content;
};

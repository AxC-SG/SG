import React from 'react';
import { usePageHeader } from '../../app/pageHeaderState';

type InventoryShellProps = {
  title: string;
  /** Show the title in the top bar instead of repeating a second heading below it. */
  titleInTopBar?: boolean;
  eyebrow?: string;
  description?: string;
  actions?: React.ReactNode;
  legacyClassName?: string;
  children: React.ReactNode;
};

export function InventoryShell({
  title,
  titleInTopBar = false,
  eyebrow,
  description,
  actions,
  legacyClassName,
  children
}: InventoryShellProps) {
  usePageHeader(titleInTopBar ? { title } : null);
  const className = ['inventory-shell', 'ui2-inventory-family', legacyClassName].filter(Boolean).join(' ');
  return (
    <section className={className}>
      <header className="inventory-shell-header">
        <div className="inventory-shell-heading">
          {eyebrow ? <span className="inventory-shell-eyebrow">{eyebrow}</span> : null}
          {titleInTopBar ? null : <h2 className="inventory-shell-title">{title}</h2>}
          {description ? <p className="inventory-shell-description">{description}</p> : null}
        </div>
        {actions ? <div className="inventory-shell-actions">{actions}</div> : null}
      </header>
      <div className="inventory-shell-body">
        {children}
      </div>
    </section>
  );
}

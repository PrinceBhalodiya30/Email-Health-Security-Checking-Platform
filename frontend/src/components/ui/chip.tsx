import { ButtonHTMLAttributes } from 'react';
import { cn } from '@/lib/utils/cn';

export function DomainChip({
  className,
  ...props
}: Readonly<ButtonHTMLAttributes<HTMLButtonElement>>) {
  return (
    <button
      type="button"
      className={cn(
        'inline-flex items-center gap-1.5 rounded-full border border-outline-subtle bg-surface px-3 py-1.5 font-mono text-[12px] font-medium text-on-surface-subtle transition-colors duration-150 ease-out hover:border-primary hover:bg-primary-container hover:text-on-primary-container focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-primary cursor-pointer',
        className,
      )}
      {...props}
    />
  );
}

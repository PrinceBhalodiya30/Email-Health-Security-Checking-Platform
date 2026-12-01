import { ButtonHTMLAttributes, forwardRef } from 'react';
import { cn } from '@/lib/utils/cn';

export interface ButtonProps extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: 'primary' | 'secondary' | 'danger' | 'ghost';
  size?: 'sm' | 'md' | 'lg';
}

export const Button = forwardRef<HTMLButtonElement, ButtonProps>(
  (
    { className, variant = 'primary', size = 'md', type = 'button', ...props },
    ref,
  ) => {
    const variantClasses = {
      primary:
        'bg-primary text-on-primary hover:bg-primary-hover focus-visible:ring-primary',
      secondary:
        'bg-surface text-on-surface border border-outline hover:bg-surface-subtle focus-visible:ring-primary',
      danger:
        'bg-error-container text-on-error-container border border-error/30 hover:bg-error/15 focus-visible:ring-error',
      ghost:
        'bg-transparent text-on-surface-subtle hover:bg-surface-muted hover:text-on-surface focus-visible:ring-primary',
    }[variant];

    const sizeClasses = {
      sm: 'px-3.5 py-2 text-[13px] leading-[18px]',
      md: 'px-5 py-2.5 text-[14px] leading-[20px]',
      lg: 'px-6 py-3 text-[15px] leading-[20px]',
    }[size];

    return (
      <button
        ref={ref}
        type={type}
        className={cn(
          'inline-flex items-center justify-center gap-2 rounded-lg font-semibold transition-colors duration-150 ease-out focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-offset-2 disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap cursor-pointer',
          variantClasses,
          sizeClasses,
          className,
        )}
        {...props}
      />
    );
  },
);

Button.displayName = 'Button';

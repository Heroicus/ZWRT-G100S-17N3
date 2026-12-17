// SPDX-License-Identifier: GPL-2.0-only
import type { SelectHTMLAttributes } from 'react';

// Repo-native implementation of the shadcn Native Select pattern:
// https://ui.shadcn.com/docs/components/base/native-select
export function NativeSelect({ className, multiple, size, ...props }: SelectHTMLAttributes<HTMLSelectElement>) {
  const single = !multiple && (size === undefined || size <= 1);
  return <span className="ferro-native-select" data-single={single ? 'true' : undefined}>
    <select {...props} multiple={multiple} size={size}
      className={className ? 'ferro-native-select__control ' + className : 'ferro-native-select__control'} />
    {single && <span className="ferro-native-select__chevron" aria-hidden="true" />}
  </span>;
}

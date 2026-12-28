import type { ReactNode } from 'react';
import { Plus, Trash2 } from 'lucide-react';

interface PlanListEditorProps {
  title: string;
  items: string[];
  listTestId: string;
  itemKeyPrefix: string;
  removeLabel: string;
  addLabel: string;
  addTestId: string;
  disabled: boolean;
  onChange: (items: string[]) => void;
  children?: ReactNode;
}

/**
 * One editable list of the response plan draft.
 *
 * The impact scope and the irreversible risks are the same editor with a
 * different vocabulary, so the drawer keeps one implementation and the parent
 * decides which draft field the list belongs to.
 */
export function PlanListEditor({
  title,
  items,
  listTestId,
  itemKeyPrefix,
  removeLabel,
  addLabel,
  addTestId,
  disabled,
  onChange,
  children,
}: PlanListEditorProps) {
  return (
    <section className="detail-block">
      <h3 className="detail-block__title">{title}</h3>
      <ul className="list-rows" data-testid={listTestId}>
        {items.map((item, index) => (
          <li className="list-row" key={`${itemKeyPrefix}-${index}`}>
            <span>{item}</span>
            <button
              type="button"
              className="icon-button"
              aria-label={removeLabel}
              title={removeLabel}
              disabled={disabled}
              onClick={() => onChange(items.filter((_, itemIndex) => itemIndex !== index))}
            >
              <Trash2 size={14} aria-hidden="true" />
            </button>
          </li>
        ))}
      </ul>
      <div className="detail-block__actions">
        <button
          type="button"
          className="button button--secondary"
          disabled={disabled}
          onClick={() => onChange([...items, ''])}
          data-testid={addTestId}
        >
          <Plus size={14} aria-hidden="true" />
          {addLabel}
        </button>
      </div>
      {children}
    </section>
  );
}

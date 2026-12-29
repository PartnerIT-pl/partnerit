// Where the keyboard starts in a view (Audit, Incidents, Issues, Systems). A view gets the keyboard when it becomes the one that
// is worked in: opened, its tab selected, or its pane reached. A view that only comes on screen beside another tab, or stays there
// while the other one is worked in, takes nothing.
import { nextTick, watch } from 'vue'
import { activeView, type ViewName } from './workspace'

export function useViewKeyboard(page: ViewName, start: () => void): void {
  watch(
    activeView,
    (now, before) => {
      if (now !== page || before === page) return
      // Not while the keyboard chooses tabs in the strip: the view is shown, the keyboard stays there.
      if (document.activeElement?.closest('[role=tablist]')) return
      void nextTick(() =>
        requestAnimationFrame(() => {
          if (activeView() !== page) return
          // A click in the pane has put the keyboard where the person wants it.
          const at = document.activeElement
          if (at && at.id !== `${page}-title` && at.closest(`#${page}-view`)) return
          start()
        }),
      )
    },
    { immediate: true },
  )
}
